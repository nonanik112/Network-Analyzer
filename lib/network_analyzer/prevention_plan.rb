# encoding: UTF-8
# lib/network_analyzer/prevention_plan.rb
# Gerçek bulgulardan deterministik önleme/aksiyon planı üretir.
#
# Kurallar:
# - Yalnızca verilen gerçek sonuç kayıtlarındaki bulgular kullanılır; sahte bulgu,
#   sahte öneri veya eksik veriden tavsiye üretilmez.
# - Her öneri önceden tanımlı bir bulgu tipi -> öneri + SLA eşlemesinden gelir.
# - Her öneri kaynak modül + kaynak zaman damgası taşır.
# - Öncelik sırası severity'ye göre kritik -> yüksek -> orta -> düşük -> bilgi.
# - Compliance aksiyon listesindeki `owner` ve `due_date` alanları boş bırakılır;
#   atama sorumluluk sahibi kişi tarafından manuel yapılır.
require 'digest'
require 'json'
require 'time'

module NetworkAnalyzer
  module PreventionPlan
    SEVERITIES = %w[critical high medium low info].freeze
    RANK = { 'critical' => 0, 'high' => 1, 'medium' => 2, 'low' => 3, 'info' => 4 }.freeze
    SLA_LABELS = {
      24 => '24 saat',
      48 => '48 saat',
      72 => '72 saat',
      168 => '7 gün',
      336 => '14 gün',
      720 => '30 gün',
      2160 => '90 gün'
    }.freeze

    SOURCE_MODULES = {
      'vuln_findings' => 'VulnScanner / Findings',
      'malware_ioc' => 'Malware/IOC',
      'phishing_awareness' => 'PhishingAwareness',
      'load_harness' => 'LoadHarness',
      'passive_mitm_audit' => 'PassiveMitmAudit'
    }.freeze

    NOTE = 'Bu plan yalnızca gerçek modül çıktılarındaki bulgulardan üretilir; öneri veya bulgu uydurulmaz. ' \
           'Owner ve due_date alanları bilinçli olarak boş bırakılmıştır ve manuel atama gerektirir.'

    class << self
      def status
        {
          available: true,
          deterministic: true,
          simulated: false,
          owner_blank: true,
          due_date_blank: true,
          source_modules: SOURCE_MODULES,
          note: NOTE
        }
      end

      def generate(dataset, generated_at: nil)
        data = dataset.is_a?(Hash) ? dataset : {}
        now = (generated_at || Time.now.utc.iso8601).to_s
        index = {}

        add = lambda do |attrs|
          item = build_action(attrs, now)
          next nil unless item
          key = dedupe_key(item)
          existing = index[key]
          if existing
            if RANK[item[:severity]].to_i < RANK[existing[:severity]].to_i
              index[key] = item
            else
              existing[:sources] = (Array(existing[:sources]) + [item[:source_module]]).uniq
            end
          else
            index[key] = item
          end
          index[key]
        end

        collect_vulnerability_items(data).each do |item|
          map_vulnerability(item, add, now)
        end

        collect_malware_results(data).each do |task|
          collect_malware_findings(task).each do |finding|
            map_malware(task, finding, add, now)
          end
        end

        collect_phishing_campaigns(data).each do |campaign|
          map_phishing(campaign, add, now)
        end

        collect_load_runs(data).each do |run|
          map_load_run(run, add, now)
        end

        collect_mitm_audits(data).each do |audit|
          collect_mitm_findings(audit).each do |finding|
            map_mitm_finding(audit, finding, add, now)
          end
        end

        actions = index.values.sort_by do |a|
          [RANK[a[:severity]].to_i, a[:sla_hours].to_i, a[:title].to_s.downcase, a[:target].to_s.downcase]
        end
        counts = SEVERITIES.each_with_object({}) { |sev, h| h[sev] = actions.count { |a| a[:severity] == sev } }
        {
          status: 'ok',
          generated_at: now,
          total: actions.length,
          counts: counts,
          actions: actions,
          source_modules: SOURCE_MODULES,
          owner_blank: true,
          due_date_blank: true,
          deterministic: true,
          simulated: false,
          fabricated: false,
          note: NOTE,
          empty_note: actions.empty? ? 'Gerçek bulgu yok; öneri üretilmedi. Bu "güvenli" hükmü değildir.' : nil
        }.compact
      end

      # Tek bir bulgu tipi için önceden tanımlı öneri/SLA eşlemesini döndürür.
      def mapping_for(finding_type)
        type = finding_type.to_s
        case type
        when 'critical_cve'
          { scope: 'vulnerability', recommendation: 'Kritik CVE için 48 saat içinde yama/güvenlik güncellemesi uygulayın, doğrulayın; mümkün değilse geçici mitigasyon uygulayın.', sla_hours: 48 }
        when 'high_cve'
          { scope: 'vulnerability', recommendation: 'Yüksek öncelikli CVE için 7 gün içinde yama/güncelleme uygulayın ve doğrulayın.', sla_hours: 168 }
        when 'medium_cve'
          { scope: 'vulnerability', recommendation: 'Orta öncelikli CVE için 30 gün içinde yama planına alın ve doğrulayın.', sla_hours: 720 }
        when 'low_cve', 'info_cve'
          { scope: 'vulnerability', recommendation: 'Düşük/bilgi düzeyli CVE için 90 gün içinde yama planına alın ve risk değerlendirmesi yapın.', sla_hours: 2160 }
        when 'vulnerability_finding'
          { scope: 'vulnerability', recommendation: 'Bulgu için yapılandırma/yama düzeltmesini uygulayın, yeniden tarama ile doğrulayın.', sla_hours: 168 }
        when 'tls_finding'
          { scope: 'vulnerability', recommendation: 'TLS/sertifika yapılandırmasını düzeltin ve yeniden denetimle doğrulayın.', sla_hours: 168 }
        when 'web_header_finding'
          { scope: 'vulnerability', recommendation: 'Eksik web güvenlik başlıklarını yapılandırın ve yeniden denetimle doğrulayın.', sla_hours: 168 }
        when 'malware_ioc'
          { scope: 'malware', recommendation: 'IOC eşleşen dosya/süreç/bağlantıyı izole edin, hash/IP engelleyin ve uç noktayı EDR/AV ile tarayın; kanıtı koruyun.', sla_hours: 24 }
        when 'phishing_click_high'
          { scope: 'phishing', recommendation: 'Departman düzeyinde tıklama oranı yüksek; 72 saat içinde hedefli farkındalık eğitimi ve tatbikat tekrarı planlayın.', sla_hours: 72 }
        when 'phishing_click_medium'
          { scope: 'phishing', recommendation: 'Departman düzeyinde tıklama oranı orta; 7 gün içinde hedefli farkındalık iletişimi ve kısa eğitim planlayın.', sla_hours: 168 }
        when 'phishing_click_low'
          { scope: 'phishing', recommendation: 'Departman düzeyinde düşük tıklama oranı; 14 gün içinde farkındalık hatırlatması planlayın.', sla_hours: 336 }
        when 'load_protection_detected'
          { scope: 'load', recommendation: 'WAF/CAPTCHA/challenge yanıtı gerçek HTTP gözleminde tespit edildi; aşama eşiklerini ve WAF/rate-limit kurallarını gözden geçirip testi düşük yük ile tekrarlayın.', sla_hours: 168 }
        when 'load_connection_error_high'
          { scope: 'load', recommendation: 'Bağlantı hata oranı yüksek; hedef kapasitesini, bağlantı havuzunu ve ağ yolunu inceleyin, yükü kademeli azaltarak doğrulayın.', sla_hours: 72 }
        when 'load_overload_5xx_429'
          { scope: 'load', recommendation: 'HTTP 429/503 yanıtları baskın; rate-limit/kapasite ayarlarını ve kuyruk yönetimini gözden geçirin.', sla_hours: 168 }
        when 'arp_duplicate_ip'
          { scope: 'mitm', recommendation: 'Aynı IP için birden fazla MAC gözlendi; switch port güvenliği, DHCP snooping ve Dynamic ARP Inspection etkinleştirin, istemciyi izole edip inceleyin.', sla_hours: 24 }
        when 'gateway_mismatch'
          { scope: 'mitm', recommendation: 'Gerçek gateway beklenen değerle uyuşmuyor; DHCP/yönlendirme yapılandırmasını doğrulayın ve yetkisiz yönlendirici olasılığını araştırın.', sla_hours: 24 }
        when 'dns_mismatch'
          { scope: 'mitm', recommendation: 'Gerçek DNS sunucuları beklenen listeyle uyuşmuyor; DHCP/DNS ayarlarını doğrulayın, yetkisiz DNS değişikliğini araştırın.', sla_hours: 24 }
        when 'cert_expired'
          { scope: 'mitm', recommendation: 'Sertifikanın süresi geçmiş; 48 saat içinde geçerli sertifikayla yenileyin ve HSTS/redirect durumunu doğrulayın.', sla_hours: 48 }
        when 'cert_self_signed'
          { scope: 'mitm', recommendation: 'Kendinden imzalı sertifika kullanılıyor; güvenilir CA tarafından imzalanmış sertifikaya geçin ve zinciri doğrulayın.', sla_hours: 72 }
        when 'cert_chain_invalid'
          { scope: 'mitm', recommendation: 'Sertifika zinciri doğrulanamıyor; eksik ara sertifikaları ve CA güven zincirini düzeltin.', sla_hours: 72 }
        when 'cert_hostname_mismatch'
          { scope: 'mitm', recommendation: 'Sertifika sunucu adıyla eşleşmiyor; doğru SAN/hostname içeren sertifikayı kurun.', sla_hours: 72 }
        when 'hsts_missing'
          { scope: 'mitm', recommendation: 'HTTPS yanıtında HSTS başlığı yok; Strict-Transport-Security: max-age=15552000; includeSubDomains ekleyin.', sla_hours: 168 }
        when 'hsts_invalid'
          { scope: 'mitm', recommendation: 'HSTS başlığı geçerli max-age içermiyor; başlığı geçerli max-age ile düzeltin.', sla_hours: 168 }
        when 'hsts_short_max_age'
          { scope: 'mitm', recommendation: 'HSTS max-age önerilen 180 günden kısa; max-age değerini 15552000 veya üzerine çıkarın.', sla_hours: 720 }
        else
          nil
        end
      end

      private

      def build_action(attrs, generated)
        raw = attrs.is_a?(Hash) ? attrs : {}
        sev = normalize_severity(raw[:severity])
        mapping = mapping_for(raw[:finding_type])
        return nil unless mapping
        title = clean(raw[:title])
        title = raw[:finding_type].to_s if title.empty?
        target = clean(raw[:target])
        source_module = clean(raw[:source_module])
        source_module = 'vuln_findings' if source_module.empty?
        source_ts = clean(raw[:source_timestamp], 80)
        timestamp_basis = 'source'
        if source_ts.empty?
          source_ts = generated
          timestamp_basis = 'plan_generated_at'
        end
        sla = raw[:sla_hours].to_i.positive? ? raw[:sla_hours].to_i : mapping[:sla_hours].to_i
        sla_label = SLA_LABELS[sla] || "#{sla} saat"
        base_id = [raw[:finding_type], source_module, target, title, raw[:cve], source_ts].join('|')
        {
          id: Digest::SHA256.hexdigest(base_id)[0, 16],
          finding_type: raw[:finding_type].to_s,
          title: title,
          target: target,
          cve: raw[:cve].to_s.empty? ? nil : raw[:cve].to_s.upcase,
          severity: sev,
          source_module: source_module,
          source_label: SOURCE_MODULES[source_module] || source_module,
          source_timestamp: source_ts,
          timestamp_basis: timestamp_basis,
          recommendation: mapping[:recommendation],
          sla_hours: sla,
          sla_label: sla_label,
          owner: '',
          due_date: '',
          owner_blank: true,
          due_date_blank: true,
          requires_manual_assignment: true,
          status: 'open',
          evidence_summary: clean(raw[:evidence_summary], 400),
          sources: [source_module]
        }.compact
      end

      def dedupe_key(item)
        if item[:cve]
          ['cve', item[:target].to_s.downcase, item[:cve].to_s.upcase].join('|')
        else
          [item[:finding_type].to_s.split('_').first, item[:target].to_s.downcase, item[:title].to_s.downcase].join('|')
        end
      end

      def normalize_severity(value)
        sev = value.to_s.strip.downcase
        return sev if SEVERITIES.include?(sev)
        case sev
        when 'crit' then 'critical'
        when 'important', 'yüksek', 'yuksek' then 'high'
        when 'moderate', 'orta' then 'medium'
        when 'düşük', 'dusuk' then 'low'
        when 'bilgi' then 'info'
        else 'info'
        end
      end

      def severity_from(raw, fallback = 'info')
        if raw.to_s.strip.empty?
          fallback
        else
          normalize_severity(raw)
        end
      end

      def clean(value, limit = 300)
        text = value.to_s.encode('UTF-8', invalid: :replace, undef: :replace, replace: '?')
        text.gsub(/\s+/, ' ').strip[0, limit].to_s
      end

      def fetch(hash, *keys)
        return nil unless hash.is_a?(Hash)
        keys.each do |k|
          return hash[k] if hash.key?(k)
          return hash[k.to_s] if hash.key?(k.to_s)
        end
        nil
      end

      def first_time(item, generated)
        return generated unless item.is_a?(Hash)
        keys = %i[observed_at found_at finished_at started_at scan_time start_time end_time
                  audited_at clicked_at recorded_at created_at timestamp reported_at]
        keys.each do |k|
          v = item[k]
          v = item[k.to_s] if (v.nil? || v.to_s.strip.empty?) && item.key?(k.to_s)
          return v.to_s if v && !v.to_s.strip.empty?
        end
        generated
      end

      def array_of(value)
        case value
        when Array then value
        when Hash then value.values
        else []
        end
      end

      def collect_vulnerability_items(data)
        out = []
        findings = data[:findings] || data['findings']
        if findings.is_a?(Hash)
          list = findings[:findings] || findings['findings']
          out.concat(Array(list).select { |x| x.is_a?(Hash) })
        end
        array_of(data[:vulnerabilities] || data['vulnerabilities']).each do |entry|
          next unless entry.is_a?(Hash)
          nested = fetch(entry, :findings, :vulnerabilities, :items)
          if nested.is_a?(Array)
            out.concat(nested.select { |x| x.is_a?(Hash) })
          elsif entry.key?(:title) || entry.key?('title') || entry.key?(:name) || entry.key?('name') ||
                entry.key?(:cve) || entry.key?('cve') || entry.key?(:vulnerability) || entry.key?('vulnerability')
            out << entry
          end
        end
        out
      end

      def collect_malware_results(data)
        list = data[:malware_tasks] || data['malware_tasks']
        array_of(list).select { |x| x.is_a?(Hash) }
      end

      def collect_malware_findings(task)
        status = fetch(task, :status).to_s.downcase
        return [] unless %w[completed ok].include?(status)
        findings = fetch(task, :findings)
        findings.is_a?(Array) ? findings.select { |f| f.is_a?(Hash) } : []
      end

      def collect_phishing_campaigns(data)
        list = data[:phishing_campaigns] || data['phishing_campaigns']
        array_of(list).select { |x| x.is_a?(Hash) && fetch(x, :status).to_s == 'completed' }
      end

      def collect_load_runs(data)
        tests = data[:tests] || data['tests']
        list = if tests.is_a?(Hash)
                 fetch(tests, :load_harness) || fetch(tests, :load_tests)
               end
        list ||= data[:load_tests] || data['load_tests']
        array_of(list).select { |x| x.is_a?(Hash) && fetch(x, :status).to_s == 'completed' }
      end

      def collect_mitm_audits(data)
        array_of(data[:mitm_audits] || data['mitm_audits'])
          .select { |x| x.is_a?(Hash) && fetch(x, :status).to_s == 'completed' }
      end

      def collect_mitm_findings(audit)
        list = fetch(audit, :findings)
        list.is_a?(Array) ? list.select { |f| f.is_a?(Hash) } : []
      end

      def cve_from(item)
        direct = fetch(item, :cve, :cve_id)
        return direct.to_s.upcase unless direct.to_s.strip.empty?
        text = [fetch(item, :title), fetch(item, :description), fetch(item, :evidence)].map(&:to_s).join(' ')
        text[/CVE-\d{4}-\d{4,}/i].to_s.upcase
      end

      def severity_for_vuln(item)
        sev = fetch(item, :severity, :risk)
        return normalize_severity(sev) unless sev.to_s.strip.empty?
        cvss = fetch(item, :cvss_score, :cvss, :score)
        score = cvss.to_f
        return 'info' if cvss.nil? || score <= 0
        if score >= 9.0
          'critical'
        elsif score >= 7.0
          'high'
        elsif score >= 4.0
          'medium'
        else
          'low'
        end
      end

      def map_vulnerability(item, add, generated)
        cve = cve_from(item)
        sev = severity_for_vuln(item)
        title = fetch(item, :title, :name, :vulnerability)
        title = clean(title)
        if title.empty?
          title = cve.empty? ? 'Zafiyet bulgusu' : "CVE bulgusu: #{cve}"
        end
        target = fetch(item, :target, :host, :ip, :url)
        target = clean(target)
        source_label = clean(fetch(item, :source))
        evidence = fetch(item, :evidence, :description, :detail)
        evidence = source_label.empty? ? evidence : "#{source_label}: #{evidence}"
        type = if !cve.empty?
                 case sev
                 when 'critical' then 'critical_cve'
                 when 'high' then 'high_cve'
                 when 'medium' then 'medium_cve'
                 when 'low' then 'low_cve'
                 else 'info_cve'
                 end
               else
                 text = [title, fetch(item, :category), fetch(item, :service)].join(' ').downcase
                 if text.match?(/\btls\b|\bssl\b|sertifika|certificate|https/)
                   'tls_finding'
                 elsif text.match?(/header|hsts|csp|x-frame|başlık/)
                   'web_header_finding'
                 else
                   'vulnerability_finding'
                 end
               end
        add.call(
          finding_type: type,
          title: title,
          target: target,
          cve: cve,
          severity: sev,
          source_module: 'vuln_findings',
          source_timestamp: first_time(item, nil),
          evidence_summary: evidence,
          sla_hours: mapping_for(type)&.dig(:sla_hours)
        )
      end

      def map_malware(task, finding, add, generated)
        ftype = clean(fetch(finding, :type))
        indicator = fetch(finding, :indicator, :indicator_value, :path, :remote)
        ftype = 'ioc_match' if ftype.empty?
        sev = severity_from(fetch(finding, :severity), 'high')
        evidence = fetch(finding, :evidence)
        evidence = [fetch(finding, :path), fetch(finding, :indicator), evidence].compact.map(&:to_s).reject(&:empty?).join(' | ')
        add.call(
          finding_type: 'malware_ioc',
          title: "Malware/IOC eşleşmesi (#{ftype})",
          target: clean(indicator).empty? ? clean(fetch(task, :target)) : clean(indicator),
          severity: sev,
          source_module: 'malware_ioc',
          source_timestamp: first_time(finding, nil) || first_time(task, nil),
          evidence_summary: evidence,
          sla_hours: mapping_for('malware_ioc')[:sla_hours]
        )
      end

      def map_phishing(campaign, add, generated)
        delivered = fetch(campaign, :delivered).to_i
        return unless delivered.positive?
        ts = first_time(campaign, nil)
        cid = fetch(campaign, :campaign_id).to_s
        departments = fetch(campaign, :departments)
        rows = if departments.is_a?(Array)
                 departments
               elsif departments.is_a?(Hash)
                 departments.map { |name, counts| (counts.is_a?(Hash) ? counts : {}).merge('department' => name) }
               else
                 []
               end
        rows.each do |dept|
          next unless dept.is_a?(Hash)
          name = clean(fetch(dept, :department, :name))
          next if name.empty?
          sent = fetch(dept, :sent).to_i
          clicked = fetch(dept, :clicked_unique, :clicked).to_i
          next unless sent.positive? && clicked.positive?
          rate = fetch(dept, :click_rate)
          rate = rate.nil? ? (clicked.to_f / sent) : rate.to_f
          next unless rate.positive?
          sev, type = if rate >= 0.30
                        ['high', 'phishing_click_high']
                      elsif rate >= 0.10
                        ['medium', 'phishing_click_medium']
                      else
                        ['low', 'phishing_click_low']
                      end
          add.call(
            finding_type: type,
            title: "Phishing tatbikatı tıklama oranı: #{name} (%#{(rate * 100).round(1)})",
            target: name,
            severity: sev,
            source_module: 'phishing_awareness',
            source_timestamp: ts,
            evidence_summary: "Kampanya #{cid}; departman toplamı: gönderim=#{sent}, tıklayan=#{clicked}; bireysel sonuç yok.",
            sla_hours: mapping_for(type)[:sla_hours]
          )
        end
      end

      def map_load_run(run, add, generated)
        ts = first_time(run, nil)
        target = clean(fetch(run, :url, :target, :target_url))
        markers = Array(fetch(run, :protection_markers)).map(&:to_s).uniq
        protection = fetch(run, :protection_detected) == true
        if protection
          add.call(
            finding_type: 'load_protection_detected',
            title: 'Yük testinde WAF/CAPTCHA/challenge yanıtı algılandı',
            target: target,
            severity: 'medium',
            source_module: 'load_harness',
            source_timestamp: ts,
            evidence_summary: "Aşama işaretlendi; belirteçler: #{markers.first(8).join(', ')}",
            sla_hours: mapping_for('load_protection_detected')[:sla_hours]
          )
          return
        end
        totals = fetch(run, :totals)
        return unless totals.is_a?(Hash)
        total = fetch(totals, :total_requests).to_i
        return unless total.positive?
        errors = fetch(totals, :connection_errors).to_i
        error_rate = fetch(totals, :connection_error_rate)
        error_rate = error_rate.nil? ? (errors.to_f / total) : error_rate.to_f
        if error_rate >= 0.25
          add.call(
            finding_type: 'load_connection_error_high',
            title: "Yük testi bağlantı hata oranı yüksek (%#{(error_rate * 100).round(1)})",
            target: target,
            severity: error_rate >= 0.50 ? 'high' : 'medium',
            source_module: 'load_harness',
            source_timestamp: ts,
            evidence_summary: "Toplam istek=#{total}, bağlantı hatası=#{errors}",
            sla_hours: mapping_for('load_connection_error_high')[:sla_hours]
          )
        end
        counts = fetch(totals, :status_counts)
        if counts.is_a?(Hash)
          overload = counts.select { |k, _| %w[429 503].include?(k.to_s) }.values.sum(&:to_i)
          ratio = overload.to_f / total
          if overload.positive? && ratio >= 0.20
            add.call(
              finding_type: 'load_overload_5xx_429',
              title: "Yük testinde 429/503 yanıt oranı yüksek (%#{(ratio * 100).round(1)})",
              target: target,
              severity: ratio >= 0.50 ? 'high' : 'medium',
              source_module: 'load_harness',
              source_timestamp: ts,
              evidence_summary: "Toplam istek=#{total}, 429/503=#{overload}",
              sla_hours: mapping_for('load_overload_5xx_429')[:sla_hours]
            )
          end
        end
      end

      def map_mitm_finding(audit, finding, add, generated)
        type = clean(fetch(finding, :type))
        return if type.empty?
        mapping = mapping_for(type)
        return unless mapping
        sev_raw = fetch(finding, :severity)
        sev = if sev_raw.to_s.strip.empty?
                case type
                when 'cert_expired' then 'critical'
                when 'arp_duplicate_ip', 'gateway_mismatch', 'dns_mismatch',
                     'cert_self_signed', 'cert_chain_invalid', 'cert_hostname_mismatch' then 'high'
                when 'hsts_missing', 'hsts_invalid' then 'medium'
                when 'hsts_short_max_age' then 'low'
                else 'medium'
                end
              else
                normalize_severity(sev_raw)
              end
        title = clean(fetch(finding, :detail, :title))
        title = "MITM/pasif denetim bulgusu: #{type}" if title.empty?
        target = clean(fetch(finding, :target))
        target = clean(fetch(audit, :target)) if target.empty?
        evidence = fetch(finding, :macs) || fetch(finding, :evidence)
        evidence = evidence.is_a?(String) ? evidence : (JSON.generate(evidence) rescue evidence.to_s)
        add.call(
          finding_type: type,
          title: title,
          target: target,
          severity: sev,
          source_module: 'passive_mitm_audit',
          source_timestamp: first_time(finding, nil) || first_time(audit, nil),
          evidence_summary: evidence,
          sla_hours: mapping[:sla_hours]
        )
      end
    end
  end
end
