# encoding: UTF-8
# lib/network_analyzer/phishing_awareness.rb
# Kurum içi farkındalık amaçlı e-posta tatbikatı motoru.
#
# Sınırlar:
# - Yalnızca yönetici tarafından yüklenen ve allowlist'te bulunan iç/test alıcılarına gönderim yapar.
# - Önceden tanımlı, nötr, marka/kurum/üst yönetici taklidi yapmayan şablonlar kullanır.
# - Her e-posta için tek kullanımlık, opak bir token üretir.
# - Token bağlantısı "Bu bir güvenlik tatbikatıydı" eğitim sayfası açar; form, parola alanı
#   veya veri toplama kodu içermez.
# - Raporlama yalnızca departman düzeyinde toplu (aggregate) yapılır; bireysel sonuç verilmez.
# - SMTP yalnızca kendi test alan adından gönderir; yapılandırma yoksa sahte "gönderildi" üretmez.
# - consent=true + authorized=true + allowlist + AuthzScope + hız sınırı zorunludur.
# - Her deneme denetim (audit) kaydına yazılabilir.
require 'json'
require 'time'
require 'securerandom'
require 'net/smtp'
require 'uri'
require 'ipaddr'

module NetworkAnalyzer
  module PhishingAwareness
    ALLOWLIST_FILE = ENV['NETANALYZER_PHISHING_ALLOWLIST'] ||
                     File.expand_path('../../config/phishing_allowlist.json', __dir__)
    TRUTHY = [true, 1, '1', 'true', 'yes', 'on', 'evet'].freeze
    MAX_BODY_CHARS = 6000
    MAX_RECIPIENTS_HARD = 500
    MAX_SENDS_PER_MINUTE_HARD = 120
    BLOCKED_HOSTS = %w[
      metadata.google.internal metadata.azure.internal metadata.tencentyun.com
      metadata.oraclecloud.com metadata.azure.com
    ].freeze

    SAFETY_NOTE = 'Bu modül yalnızca iç farkındalık tatbikatıdır; parola/OTP/çerez toplamaz, ' \
                  'form içermez, marka veya kişi taklidi yapmaz ve bireysel sonuç raporlamaz. ' \
                  'Sonuçlar yalnızca departman düzeyinde toplu gösterilir.'

    TEMPLATES = {
      'link_check' => {
        id: 'link_check',
        name: 'Bağlantı Güvenliği Farkındalık Tatbikatı',
        subject: '[Güvenlik Tatbikatı] E-posta bağlantısı kontrolü',
        heading: 'E-posta Bağlantısı Güvenliği Tatbikatı',
        paragraphs: [
          'Bu e-posta, kurum içi bilgi güvenliği farkındalık tatbikatı kapsamında gönderilmiştir.',
          'Bir bağlantıya tıklamadan önce alan adının kurumunuzun beklediği adresle eşleştiğini kontrol edin ve tanımadığınız göndericilerden gelen bağlantılara güvenmeyin.',
          'Bu tatbikatta sizden parola, doğrulama kodu, ödeme bilgisi veya kişisel bilgi istenmez; hiçbir veri toplanmaz.'
        ],
        cta: 'Farkındalık sayfasını aç'
      },
      'attachment_check' => {
        id: 'attachment_check',
        name: 'Beklenmeyen Ek Dosya Farkındalık Tatbikatı',
        subject: '[Güvenlik Tatbikatı] Beklenmeyen ek dosyaları nasıl kontrol edersiniz?',
        heading: 'Beklenmeyen Ek Dosya Farkındalık Tatbikatı',
        paragraphs: [
          'Bu e-posta, kurum içi bilgi güvenliği farkındalık tatbikatı kapsamında gönderilmiştir.',
          'Beklemediğiniz bir ek veya belge bağlantısı geldiğinde göndericiyi bağımsız bir kanaldan doğrulayın; makro çalıştırmayın ve dosyayı açmadan önce güvenlik ekibine danışın.',
          'Bu tatbikatta e-posta içinde gerçek bir ek dosya yoktur ve sizden hiçbir bilgi veya parola istenmez.'
        ],
        cta: 'Farkındalık sayfasını aç'
      },
      'payment_check' => {
        id: 'payment_check',
        name: 'Ödeme Talebi Doğrulama Farkındalık Tatbikatı',
        subject: '[Güvenlik Tatbikatı] Hesap/ödeme değişikliği taleplerini doğrulama',
        heading: 'Ödeme Talebi Doğrulama Farkındalık Tatbikatı',
        paragraphs: [
          'Bu e-posta, kurum içi bilgi güvenliği farkındalık tatbikatı kapsamında gönderilmiştir.',
          'Hesap veya ödeme bilgisi değişikliği taleplerini her zaman bilinen bir telefon numarasından ikinci bir kanalla doğrulayın.',
          'Bu tatbikatta herhangi bir ödeme, IBAN veya kişisel veri talep edilmez; hiçbir bilgi toplanmaz.'
        ],
        cta: 'Farkındalık sayfasını aç'
      }
    }.freeze

    @mutex = Mutex.new
    @campaigns = {}

    class << self
      def reset!
        @mutex.synchronize { @campaigns = {} }
      end

      def templates
        TEMPLATES.values.map { |t| { id: t[:id], name: t[:name] } }
      end

      def status
        allow = load_allowlist
        {
          available: allow[:loaded],
          allowlist_path: allow[:path],
          allowlist_loaded: allow[:loaded],
          allowlist_error: allow[:reason],
          allowed_domains: Array(allow[:allowed_domains]),
          own_test_domain: allow[:own_test_domain],
          smtp_configured: smtp_config(allow)[:configured],
          templates: templates,
          max_recipients: allow[:max_recipients_per_campaign],
          max_sends_per_minute: allow[:max_sends_per_minute],
          requires_consent: true,
          requires_authorized: true,
          requires_scope: true,
          aggregate_only: true,
          no_credentials_collected: true,
          no_forms: true,
          simulated: false,
          safety_note: SAFETY_NOTE
        }
      end

      def load_allowlist(path: ALLOWLIST_FILE)
        return { loaded: false, reason: 'allowlist_file_missing', path: path } unless File.file?(path)
        data = JSON.parse(File.read(path, encoding: 'UTF-8'))
        return { loaded: false, reason: 'invalid_allowlist_format', path: path } unless data.is_a?(Hash)

        domains = Array(data['allowed_domains']).map { |d| d.to_s.strip.downcase }.reject(&:empty?).uniq
        own = data['own_test_domain'].to_s.strip.downcase
        own = domains.first.to_s if own.empty?
        return { loaded: false, reason: 'no_allowed_domains', path: path } if domains.empty?
        unless domains.include?(own)
          return { loaded: false, reason: 'own_test_domain_not_allowlisted', path: path }
        end

        max_recipients = [[data['max_recipients_per_campaign'].to_i, 1].max, MAX_RECIPIENTS_HARD].min
        max_rate = [[data['max_sends_per_minute'].to_i, 1].max, MAX_SENDS_PER_MINUTE_HARD].min
        recipients = Array(data['allowed_recipients']).map { |r| r.to_s.strip.downcase }.reject(&:empty?)
        {
          loaded: true,
          path: path,
          allowed_domains: domains,
          allowed_recipients: recipients,
          own_test_domain: own,
          from_address: data['from_address'].to_s.strip,
          max_recipients_per_campaign: max_recipients,
          max_sends_per_minute: max_rate
        }
      rescue JSON::ParserError => e
        { loaded: false, reason: "invalid_json: #{e.message[0, 120]}", path: path }
      rescue => e
        { loaded: false, reason: "load_error: #{e.message[0, 120]}", path: path }
      end

      def truthy?(value)
        v = value.is_a?(String) ? value.strip.downcase : value
        TRUTHY.include?(v)
      end

      def valid_email?(value)
        text = value.to_s.strip
        return false if text.empty? || text.length > 254 || text.match?(/[\r\n\s]/)
        return false unless text.match?(/\A[^@\s]+@[^@\s]+\.[^@\s]+\z/)
        true
      end

      def email_domain(value)
        value.to_s.strip.downcase.split('@', 2).last.to_s
      end

      def safe_host?(host)
        h = host.to_s.strip.downcase
        return false if h.empty? || BLOCKED_HOSTS.include?(h)
        begin
          ip = IPAddr.new(h.delete('[]'))
          return false if ip.ipv4_mapped?
          return false if ip.link_local?
          return false if ip.ipv6? && ip.to_string.downcase.start_with?('fe80')
        rescue IPAddr::InvalidAddressError
          # hostname; metadata listesi yukarıda kontrol edildi
        end
        true
      end

      def smtp_config(allow)
        host = ENV['NETANALYZER_PHISHING_SMTP_HOST'].to_s.strip
        port = (ENV['NETANALYZER_PHISHING_SMTP_PORT'] || '587').to_i
        from = (ENV['NETANALYZER_PHISHING_SMTP_FROM'].to_s.strip)
        from = allow[:from_address].to_s.strip if from.empty?
        own = allow[:own_test_domain].to_s
        from = "farkindalik@#{own}" if from.empty? && !own.empty?
        from_domain = email_domain(from)
        configured = !host.empty? && !from.empty? && safe_host?(host) &&
                     port.between?(1, 65_535) && !own.empty? && from_domain == own &&
                     allow[:allowed_domains].include?(from_domain)
        {
          configured: configured,
          host: host,
          port: port,
          from: from,
          own_test_domain: own,
          user: ENV['NETANALYZER_PHISHING_SMTP_USER'].to_s,
          password: ENV['NETANALYZER_PHISHING_SMTP_PASSWORD'].to_s,
          auth: ENV['NETANALYZER_PHISHING_SMTP_AUTH'].to_s,
          starttls: ENV['NETANALYZER_PHISHING_SMTP_STARTTLS'].to_s != '0'
        }
      end

      def normalize_recipients(raw)
        list = raw.is_a?(Array) ? raw : []
        out = []
        invalid = []
        list.each_with_index do |entry, idx|
          email = nil
          dept = nil
          if entry.is_a?(Hash)
            email = entry['email'] || entry[:email]
            dept = entry['department'] || entry[:department] || entry['departman'] || entry[:departman]
          elsif entry.is_a?(String)
            parts = entry.strip.split(/[,;\t]/, 2)
            email = parts[0]
            dept = parts[1]
          end
          email = email.to_s.strip.downcase
          dept = dept.to_s.strip.gsub(/\s+/, ' ')
          dept = 'genel' if dept.empty?
          if valid_email?(email) && dept.length <= 120
            out << { email: email, department: dept }
          else
            invalid << idx + 1
          end
        end
        [out, invalid]
      end

      def render_template(template_id, token_url, department = nil)
        tpl = TEMPLATES[template_id.to_s]
        return nil unless tpl
        dept_note = department.to_s.strip.empty? ? '' : " (Departman: #{department})"
        text = [
          tpl[:heading],
          '',
          *tpl[:paragraphs],
          '',
          "#{tpl[:cta]} (güvenlik tatbikatı bağlantısı):",
          token_url.to_s,
          '',
          'Bu bağlantı yalnızca farkındalık eğitim sayfasını açar; form veya veri toplama içermez.'
        ].join("\n")
        html_paras = tpl[:paragraphs].map { |p| "<p>#{escape_html(p)}</p>" }.join("\n")
        html = <<~HTML
          <!DOCTYPE html>
          <html lang="tr"><head><meta charset="utf-8"><title>#{escape_html(tpl[:subject])}</title></head>
          <body style="font-family:Arial,sans-serif;color:#1f2937;line-height:1.5">
          <h2>#{escape_html(tpl[:heading])}</h2>
          #{html_paras}
          <p><a href="#{escape_html(token_url)}">#{escape_html(tpl[:cta])}</a></p>
          <p style="color:#6b7280;font-size:12px">Bu e-posta kurum içi farkındalık tatbikatıdır; hiçbir kimlik bilgisi veya kişisel veri toplanmaz.#{escape_html(dept_note)}</p>
          </body></html>
        HTML
        {
          template_id: tpl[:id],
          template_name: tpl[:name],
          subject: tpl[:subject],
          text_body: clip(text),
          html_body: clip(html)
        }
      end

      # Kampanyayı doğrular ve kuyruğa alır; gerçek gönderim deliver ile yapılır.
      def create_campaign(recipients:, template: 'link_check', consent: false, authorized: false,
                          scope_check: nil, audit: nil, allowlist: nil, deliverer: nil,
                          base_url: 'http://127.0.0.1:4599', campaign_id: nil, now: Time.now,
                          sleeper: nil)
        attempt = lambda do |result|
          audit_attempt(audit, action: 'phishing_simulation', target: 'internal-awareness',
                        task_id: campaign_id, result: result)
        end
        unless truthy?(consent) && truthy?(authorized)
          res = denied_result('consent_required', 'consent=true ve authorized=true zorunludur')
          attempt.call(res)
          return res
        end

        allow = allowlist || load_allowlist
        unless allow.is_a?(Hash) && allow[:loaded]
          res = denied_result(allow.is_a?(Hash) ? (allow[:reason] || 'allowlist_unavailable') : 'allowlist_unavailable',
                              'Farkındalık alıcı allowlist dosyası yüklenemedi; fail-closed.')
          attempt.call(res)
          return res
        end
        if allowlist && !allowlist.key?(:allowed_domains)
          res = denied_result('invalid_allowlist', 'Allowlist biçimi geçersiz.')
          attempt.call(res)
          return res
        end

        tpl = TEMPLATES[template.to_s]
        unless tpl
          res = error_result('invalid_template', 'Önceden tanımlı şablon bulunamadı.', template: template.to_s)
          attempt.call(res)
          return res
        end

        normalized, invalid = normalize_recipients(recipients)
        if invalid.any?
          res = error_result('invalid_recipient', "Geçersiz alıcı satırı: #{invalid.first(5).join(', ')}",
                             invalid_count: invalid.length)
          attempt.call(res)
          return res
        end
        if normalized.empty?
          res = error_result('no_recipients', 'Alıcı listesi boş.')
          attempt.call(res)
          return res
        end
        if normalized.length > allow[:max_recipients_per_campaign].to_i
          res = denied_result('recipient_limit_exceeded',
                              "Alıcı sayısı sınırı aşıldı (#{allow[:max_recipients_per_campaign]}).")
          attempt.call(res)
          return res
        end

        # Aynı e-posta birden fazla satırda olmasın; tekilleştir.
        normalized = normalized.uniq { |r| r[:email] }
        allowed_domains = Array(allow[:allowed_domains]).map(&:downcase)
        explicit = Array(allow[:allowed_recipients]).map(&:downcase)
        not_allowed = normalized.reject do |r|
          explicit.include?(r[:email]) || allowed_domains.include?(email_domain(r[:email]))
        end
        unless not_allowed.empty?
          res = denied_result('recipient_not_allowlisted',
                              'Allowlist dışında alıcı var; tatbikat başlatılmadı.',
                              denied_count: not_allowed.length)
          attempt.call(res)
          return res
        end

        unless scope_check.respond_to?(:call)
          res = denied_result('scope_check_unavailable', 'AuthzScope kapsam kapısı yok; fail-closed.')
          attempt.call(res)
          return res
        end
        normalized.map { |r| email_domain(r[:email]) }.uniq.each do |domain|
          ok = begin
            scope_check.call(domain, 'phishing')
          rescue StandardError
            false
          end
          unless ok
            res = denied_result('target_out_of_scope',
                                'Alıcı alan adı yetkili kapsamda değil; fail-closed.',
                                domain: domain)
            attempt.call(res)
            return res
          end
        end

        base = base_url.to_s.strip
        uri = begin
          URI.parse(base)
        rescue URI::InvalidURIError
          nil
        end
        unless uri && %w[http https].include?(uri.scheme) && !uri.host.to_s.empty? && safe_host?(uri.host)
          res = error_result('invalid_base_url', 'Eğitim sayfası taban adresi http(s) olmalıdır.')
          attempt.call(res)
          return res
        end

        smtp = smtp_config(allow)
        from_domain = email_domain(smtp[:from])
        unless !from_domain.empty? && from_domain == allow[:own_test_domain] &&
               Array(allow[:allowed_domains]).include?(from_domain)
          res = denied_result('smtp_from_domain_not_allowed',
                              'SMTP gönderen adresi kendi test alan adınız olmalıdır.')
          attempt.call(res)
          return res
        end

        custom_deliverer = deliverer.respond_to?(:call) ? deliverer : nil
        if custom_deliverer.nil? && !smtp[:configured]
          res = {
            status: 'unavailable', reason: 'smtp_not_configured', simulated: false,
            detail: 'SMTP yapılandırılmadı; sahte gönderim kaydı üretilmez.',
            no_credentials_collected: true, safety_note: SAFETY_NOTE
          }
          attempt.call(res)
          return res
        end

        id = (campaign_id || SecureRandom.hex(6)).to_s
        tokens = {}
        recipient_tokens = []
        @mutex.synchronize do
          normalized.each_index do |i|
            loop do
              token = SecureRandom.urlsafe_base64(24)
              if !tokens.key?(token) && !@campaigns.values.any? { |c| c[:tokens].key?(token) }
                tokens[token] = i
                recipient_tokens << token
                break
              end
            end
          end
          departments = normalized.map { |r| r[:department] }.uniq.each_with_object({}) do |d, h|
            h[d] = { sent: 0, clicked: 0 }
          end
          campaign = {
            id: id,
            template: tpl[:id],
            template_name: tpl[:name],
            status: 'queued',
            created_at: now.utc.iso8601,
            started_at: nil,
            finished_at: nil,
            base_url: uri.to_s.sub(%r{/+\z}, ''),
            recipients: normalized.map { |r| r.merge(sent: false, failed: false, error: nil, clicked: false, clicked_at: nil) },
            recipient_tokens: recipient_tokens,
            tokens: tokens,
            departments: departments,
            delivered: 0,
            failed: 0,
            clicked: 0,
            cancelled: false,
            rate_per_minute: allow[:max_sends_per_minute].to_i,
            custom_deliverer: custom_deliverer,
            audit_callback: audit,
            smtp: smtp.slice(:host, :port, :from, :user, :password, :auth, :starttls, :own_test_domain),
            sleeper: sleeper
          }
          @campaigns[id] = campaign
        end
        summary = campaign_summary(@mutex.synchronize { @campaigns[id] })
        attempt.call(summary.merge(event: 'created'))
        summary
      end

      # Kuyruktaki kampanyayı gerçekten gönderir. Ağ/SMTP hatası sahte başarıya dönüşmez.
      def deliver(campaign_id, audit: nil, deliverer: nil)
        campaign = @mutex.synchronize { @campaigns[campaign_id.to_s] }
        return error_result('campaign_not_found', 'Kampanya bulunamadı.') unless campaign

        now = Time.now
        @mutex.synchronize do
          return campaign_summary(campaign) if %w[sending completed cancelled error unavailable].include?(campaign[:status])
          campaign[:status] = 'sending'
          campaign[:started_at] = now.utc.iso8601
        end

        sender = deliverer.respond_to?(:call) ? deliverer : campaign[:custom_deliverer]
        sender ||= default_deliverer
        sleeper = campaign[:sleeper] || ->(sec) { sleep(sec) }
        rate = [[campaign[:rate_per_minute].to_i, 1].max, MAX_SENDS_PER_MINUTE_HARD].min
        min_interval = 60.0 / rate
        last_sent = nil

        indexes = @mutex.synchronize { campaign[:recipients].each_index.to_a }
        indexes.each do |idx|
          break if @mutex.synchronize { campaign[:cancelled] }

          recipient = @mutex.synchronize { campaign[:recipients][idx].dup }
          token = @mutex.synchronize { campaign[:recipient_tokens][idx] }
          if last_sent
            wait = min_interval - (Time.now - last_sent)
            if wait.positive?
              steps = [[wait, 2.0].min, 0.05].max
              sleep_until = Time.now + wait
              while Time.now < sleep_until
                break if @mutex.synchronize { campaign[:cancelled] }
                sleeper.call([steps, sleep_until - Time.now].min)
              end
            end
          end
          break if @mutex.synchronize { campaign[:cancelled] }

          token_url = "#{campaign[:base_url]}/phishing/education/#{token}"
          mail = render_template(campaign[:template], token_url, recipient[:department])
          ok = false
          err = nil
          begin
            result = sender.call(
              { email: recipient[:email], department: recipient[:department] },
              mail,
              campaign[:smtp].dup
            )
            ok = result == true || (result.is_a?(Hash) && (result[:ok] == true || result['ok'] == true))
          rescue => e
            err = "#{e.class}: #{e.message.to_s[0, 160]}"
          end
          last_sent = Time.now if ok
          @mutex.synchronize do
            rec = campaign[:recipients][idx]
            dept = (campaign[:departments][rec[:department]] ||= { sent: 0, clicked: 0 })
            if ok
              rec[:sent] = true
              campaign[:delivered] += 1
              dept[:sent] += 1
            else
              rec[:failed] = true
              rec[:error] = err || 'delivery_rejected'
              campaign[:failed] += 1
            end
          end
        end

        final = @mutex.synchronize do
          if campaign[:cancelled]
            campaign[:status] = 'cancelled'
          elsif campaign[:delivered].to_i.zero?
            campaign[:status] = 'error'
            campaign[:error] = campaign[:failed].positive? ? 'delivery_failed' : 'no_delivery'
          else
            campaign[:status] = 'completed'
          end
          campaign[:finished_at] = Time.now.utc.iso8601
          campaign_summary(campaign)
        end
        audit_attempt(audit || campaign_audit(campaign), action: 'phishing_simulation',
                      target: 'internal-awareness', task_id: campaign_id,
                      result: final.slice(:status, :delivered, :failed, :clicked_unique, :click_rate))
        final
      end

      def record_click(token, audit: nil)
        token = token.to_s
        return { found: false, status: 'unknown_token', simulated: false } if token.empty?
        found = nil
        @mutex.synchronize do
          @campaigns.each_value do |campaign|
            idx = campaign[:tokens][token]
            next if idx.nil?
            rec = campaign[:recipients][idx]
            next unless rec
            unless rec[:clicked]
              rec[:clicked] = true
              rec[:clicked_at] = Time.now.utc.iso8601
              campaign[:clicked] += 1
              dept = (campaign[:departments][rec[:department]] ||= { sent: 0, clicked: 0 })
              dept[:clicked] += 1
            end
            found = { found: true, status: 'recorded', campaign_id: campaign[:id],
                      department: rec[:department], simulated: false }
            break
          end
        end
        if found
          audit_attempt(audit, action: 'phishing_education_click', target: 'internal-awareness',
                        task_id: found[:campaign_id], result: { clicked: true })
        else
          audit_attempt(audit, action: 'phishing_education_click', target: 'internal-awareness',
                        result: { clicked: false, reason: 'unknown_token' })
        end
        found || { found: false, status: 'unknown_token', simulated: false }
      end

      def cancel_campaign(campaign_id, audit: nil)
        summary = @mutex.synchronize do
          c = @campaigns[campaign_id.to_s]
          next nil unless c
          c[:cancelled] = true
          c[:status] = 'cancelled' if %w[queued sending].include?(c[:status])
          c[:finished_at] ||= Time.now.utc.iso8601 if c[:status] == 'cancelled'
          campaign_summary(c)
        end
        return error_result('campaign_not_found', 'Kampanya bulunamadı.') unless summary
        audit_attempt(audit, action: 'phishing_simulation_cancel', target: 'internal-awareness',
                      task_id: campaign_id, result: { status: summary[:status] })
        summary
      end

      def campaign(campaign_id)
        c = @mutex.synchronize { @campaigns[campaign_id.to_s] }
        c ? campaign_summary(c) : nil
      end

      def list_campaigns
        rows = @mutex.synchronize { @campaigns.values.map { |c| campaign_summary(c) } }
        rows.sort_by { |r| r[:created_at].to_s }
      end

      def education_page_html(found: true)
        title = 'Bu bir güvenlik tatbikatıydı'
        note = if found
                 'Bağlantıya tıkladınız. Bu e-posta bir farkındalık tatbikatıydı; parola, doğrulama kodu veya kişisel bilgi istemedi ve hiçbir form verisi toplamadı.'
               else
                 'Bu sayfa yalnızca bir farkındalık tatbikatı eğitim sayfasıdır; parola, doğrulama kodu veya kişisel bilgi istemez ve hiçbir form verisi toplamaz.'
               end
        <<~HTML
          <!DOCTYPE html>
          <html lang="tr">
          <head>
            <meta charset="utf-8">
            <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>#{title}</title>
            <style>
              body{font-family:Arial,sans-serif;background:#f3f4f6;color:#111827;margin:0;padding:40px 16px}
              main{max-width:640px;margin:0 auto;background:#fff;border:1px solid #d1d5db;border-radius:12px;padding:28px}
              h1{font-size:24px;margin:0 0 12px}
              p{line-height:1.6}
              .hint{background:#ecfdf5;border:1px solid #a7f3d0;border-radius:8px;padding:12px;color:#065f46}
              .small{font-size:12px;color:#6b7280}
            </style>
          </head>
          <body>
            <main>
              <h1>#{title}</h1>
              <p>#{note}</p>
              <p class="hint">Farkındalık ipucu: Bir bağlantıya tıklamadan önce gönderici adresini, alan adını ve beklenen bağlamı kontrol edin. Şüpheli e-postaları güvenlik ekibinize bildirin.</p>
              <p class="small">Bu sayfada form, giriş alanı, parola alanı, çerez veya izleme kodu yoktur.</p>
            </main>
          </body>
          </html>
        HTML
      end

      private

      def campaign_summary(c)
        depts = c[:departments].map do |name, counts|
          sent = counts[:sent].to_i
          clicked = counts[:clicked].to_i
          {
            department: name,
            sent: sent,
            clicked_unique: clicked,
            click_rate: sent.positive? ? (clicked.to_f / sent).round(4) : 0.0
          }
        end.sort_by { |d| d[:department].to_s }
        delivered = c[:delivered].to_i
        clicked = c[:clicked].to_i
        {
          campaign_id: c[:id],
          status: c[:status],
          template_id: c[:template],
          template_name: c[:template_name],
          created_at: c[:created_at],
          started_at: c[:started_at],
          finished_at: c[:finished_at],
          recipient_count: c[:recipients].length,
          delivered: delivered,
          failed: c[:failed].to_i,
          clicked_unique: clicked,
          click_rate: delivered.positive? ? (clicked.to_f / delivered).round(4) : 0.0,
          departments: depts,
          aggregate_only: true,
          no_per_person_results: true,
          no_credentials_collected: true,
          no_forms: true,
          simulated: false,
          source: 'phishing_awareness',
          safety_note: SAFETY_NOTE,
          error: c[:error]
        }.compact
      end

      def campaign_audit(c)
        c[:audit_callback]
      end

      def default_deliverer
        lambda do |recipient, mail, smtp|
          require 'net/smtp'
          host = smtp[:host].to_s
          port = smtp[:port].to_i
          user = smtp[:user].to_s
          password = smtp[:password].to_s
          auth = smtp[:auth].to_s
          starttls = smtp[:starttls] != false
          smtp_session = Net::SMTP.new(host, port)
          smtp_session.enable_starttls_auto if starttls
          auth_type = if user.empty?
                        nil
                      elsif auth.empty?
                        :login
                      else
                        auth.to_sym
                      end
          helo = smtp[:own_test_domain].to_s.empty? ? 'localhost' : smtp[:own_test_domain].to_s
          smtp_session.start(helo, user.empty? ? nil : user, user.empty? ? nil : password, auth_type) do |s|
            # HTML + düz metin alternatifli basit multipart e-posta.
            boundary = "----netanalyzer-#{SecureRandom.hex(8)}"
            msg = [
              "From: #{smtp[:from]}",
              "To: #{recipient[:email]}",
              "Subject: =?UTF-8?B?#{[mail[:subject]].pack('m0')}?=",
              'MIME-Version: 1.0',
              "Content-Type: multipart/alternative; boundary=\"#{boundary}\"",
              '',
              "--#{boundary}",
              'Content-Type: text/plain; charset=UTF-8',
              'Content-Transfer-Encoding: 8bit',
              '',
              mail[:text_body],
              "--#{boundary}",
              'Content-Type: text/html; charset=UTF-8',
              'Content-Transfer-Encoding: 8bit',
              '',
              mail[:html_body],
              "--#{boundary}--",
              ''
            ].join("\r\n")
            s.send_message(msg, smtp[:from], recipient[:email])
          end
          { ok: true }
        end
      end

      def audit_attempt(audit, payload)
        return unless audit.respond_to?(:call)
        audit.call(payload)
      rescue StandardError
        nil
      end

      def denied_result(reason, detail = nil, extra = {})
        {
          status: 'denied', reason: reason, error: reason, detail: detail,
          simulated: false, no_credentials_collected: true, safety_note: SAFETY_NOTE,
          aggregate_only: true
        }.merge(extra)
      end

      def error_result(reason, detail = nil, extra = {})
        {
          status: 'error', reason: reason, error: reason, detail: detail,
          simulated: false, no_credentials_collected: true, safety_note: SAFETY_NOTE,
          aggregate_only: true
        }.merge(extra)
      end

      def clip(value)
        text = value.to_s.encode('UTF-8', invalid: :replace, undef: :replace, replace: '?')
        text.length > MAX_BODY_CHARS ? text[0, MAX_BODY_CHARS] : text
      end

      def escape_html(value)
        value.to_s.gsub('&', '&amp;').gsub('<', '&lt;').gsub('>', '&gt;')
             .gsub('"', '&quot;').gsub("'", '&#39;')
      end
    end
  end
end
