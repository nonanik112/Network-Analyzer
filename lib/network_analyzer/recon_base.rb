# encoding: UTF-8
# lib/network_analyzer/recon_base.rb
# Bilgi Toplama Tabanı — yetkili hedefe karşı gerçek, sınırlı ve salt-okunur
# keşif adımları çalıştırır.
#
# Bu modül:
# - Yalnızca consent=true + authorized=true + AuthzScope kapsamındaki hedefte çalışır.
# - Sahte/sabit sonuç üretmez; yanıt yoksa açık hata/boş gözlem döner.
# - Kimlik denemesi, parola toplama, yazma, exploit veya yıkıcı işlem yapmaz.
# - Link-local / cloud metadata hedeflerini her durumda engeller.
# - Her çalıştırma audit callback'i ile denetim kaydına yazılabilir.
require 'socket'
require 'timeout'
require 'resolv'
require 'net/http'
require 'openssl'
require 'uri'
require 'ipaddr'
require 'time'
require 'json'

module NetworkAnalyzer
  module ReconBase
    DEFAULT_TARGET = '92.45.62.51'.freeze
    MAX_PORTS = 128
    MAX_THREADS = 20
    TRUTHY = [true, 1, '1', 'true', 'yes', 'on', 'evet'].freeze
    BLOCKED_HOSTS = %w[
      metadata.google.internal metadata.azure.internal metadata.tencentyun.com
      metadata.oraclecloud.com metadata.azure.com
    ].freeze
    BLOCKED_IPS = %w[
      169.254.169.254 100.100.100.200 fd00:ec2::254
    ].freeze

    DEFAULT_PORTS = [
      21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
      1433, 1521, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017
    ].freeze

    SERVICE_NAMES = {
      21 => 'FTP', 22 => 'SSH', 23 => 'Telnet', 25 => 'SMTP', 53 => 'DNS',
      80 => 'HTTP', 110 => 'POP3', 111 => 'rpcbind', 135 => 'MSRPC',
      139 => 'NetBIOS', 143 => 'IMAP', 443 => 'HTTPS', 445 => 'SMB',
      587 => 'SMTP submission', 993 => 'IMAPS', 995 => 'POP3S',
      1433 => 'MSSQL', 1521 => 'Oracle', 3306 => 'MySQL', 3389 => 'RDP',
      5432 => 'PostgreSQL', 5900 => 'VNC', 6379 => 'Redis', 8080 => 'HTTP-Alt',
      8443 => 'HTTPS-Alt', 9200 => 'Elasticsearch', 27017 => 'MongoDB'
    }.freeze

    HTTP_HEADER_WHITELIST = %w[
      server x-powered-by content-type content-length location via
      strict-transport-security x-frame-options content-security-policy
      x-content-type-options referrer-policy permissions-policy
    ].freeze

    ACTIONS = {
      'dns_records' => {
        id: 'dns_records', name: 'DNS Kayıt Numaralandırma',
        category: 'Pasif / DNS',
        description: 'Hedef alan adı için A/AAAA/CNAME/MX/NS/TXT kayıtlarını; IP hedef için PTR kaydını gerçek DNS sorgusuyla toplar.',
        mitre: ['T1590.002', 'T1596.001'],
        required_action: 'scan', tab: 'dns', default_port: nil,
        params: { timeout: '1-8 sn (varsayılan 3)' },
        safe_note: 'Salt okunur DNS sorgusudur; hedefe paket gönderilmez, üçüncü taraf servise veri yüklenmez.'
      },
      'port_discovery' => {
        id: 'port_discovery', name: 'TCP Port Keşfi',
        category: 'Aktif / Ağ',
        description: 'Hedefin seçilen portlarında gerçek TCP connect denemesi yapar; açık portları ve temel servis adlarını raporlar.',
        mitre: ['T1046'],
        required_action: 'scan', tab: 'ports', default_port: nil,
        params: { ports: 'virgül/aralık (örn. 22,80,443,8000-8010); boşsa yaygın 26 port', timeout: '0.2-3 sn (varsayılan 1)' },
        safe_note: 'En fazla 128 port ve 20 eşzamanlı bağlantı; yazma, kimlik denemesi veya exploit yoktur.'
      },
      'service_banner' => {
        id: 'service_banner', name: 'Servis Banner Toplama',
        category: 'Aktif / Servis',
        description: 'Seçilen portlara bağlanıp sunucunun kendiliğinden gönderdiği ilk baytları (banner) pasif olarak okur.',
        mitre: ['T1046', 'T1595.002'],
        required_action: 'scan', tab: 'discoveryplus', default_port: nil,
        params: { ports: 'virgül/aralık; boşsa 11 yaygın servis portu', timeout: '0.2-3 sn (varsayılan 1)' },
        safe_note: 'Sadece pasif okuma yapılır; protokol komutu gönderilmez, kimlik bilgisi istenmez.'
      },
      'http_fingerprint' => {
        id: 'http_fingerprint', name: 'HTTP Başlık Parmak İzi',
        category: 'Aktif / Web',
        description: 'Hedefin belirtilen port/yolunda gerçek HTTP HEAD (gerekirse GET) isteğiyle durum kodu, sunucu ve güvenlik başlıklarını toplar.',
        mitre: ['T1595.002', 'T1592.002'],
        required_action: 'scan', tab: 'http', default_port: 80,
        params: { scheme: 'http | https', port: '1-65535 (varsayılan 80; https için 443)', path: 'yalnızca yol (varsayılan /)', timeout: '1-10 sn (varsayılan 5)' },
        safe_note: 'Salt okunur istek; form/oturum/ kimlik denemesi yoktur. Yanıt gövdesi kaydedilmez.'
      },
      'tls_fingerprint' => {
        id: 'tls_fingerprint', name: 'TLS Sertifika Parmak İzi',
        category: 'Aktif / TLS',
        description: 'Gerçek TLS el sıkışmasıyla sertifika konusu, düzenleyicisi, SAN, geçerlilik tarihleri, protokol ve şifre paketini toplar.',
        mitre: ['T1596.003', 'T1595.002'],
        required_action: 'scan', tab: 'http', default_port: 443,
        params: { port: '1-65535 (varsayılan 443)', timeout: '1-10 sn (varsayılan 5)' },
        safe_note: 'Yalnızca el sıkışma ve sertifika okuma; uygulama verisi gönderilmez. Sertifika zinciri doğrulanmaz.'
      }
    }.freeze

    WORKFLOW = [
      { step: 1, title: 'Kapsam, yetki ve iletişim doğrulaması', actions: [], tab: 'authz',
        detail: 'Hedefin AuthzScope kapsamında olduğunu, yazılı yetkiyi ve test penceresini doğrulayın; consent + authorized işaretleyin.' },
      { step: 2, title: 'DNS ve isim yüzeyi', actions: ['dns_records'], tab: 'dns',
        detail: 'A/AAAA/MX/NS/TXT/PTR kayıtlarıyla hedefin gerçek isim ve posta yüzeyini çıkarın.' },
      { step: 3, title: 'Açık port ve servis yüzeyi', actions: ['port_discovery', 'service_banner'], tab: 'ports',
        detail: 'Yaygın portlarda TCP connect ile açık portları bulun; yalnızca pasif banner okuyun.' },
      { step: 4, title: 'Web ve TLS parmak izi', actions: ['http_fingerprint', 'tls_fingerprint'], tab: 'http',
        detail: 'HTTP başlıkları ve TLS sertifikasıyla teknoloji/sertifika yüzeyini belgeleyin.' },
      { step: 5, title: 'Bulguları Saldırı Tabanı ile doğrula', actions: [], tab: 'attack',
        detail: 'Keşif çıktılarını yetkili, zararsız doğrulama adımlarına (yönetim yüzeyi, HTTP metotları, yansıma testi) taşıyın.' }
    ].freeze

    class << self
      def status(default_target: DEFAULT_TARGET, authorized_targets: [])
        {
          status: 'ok',
          engine: 'recon_base',
          simulated: false,
          real_execution: true,
          default_target: default_target.to_s,
          authorized_targets: Array(authorized_targets).map(&:to_s),
          action_count: ACTIONS.length,
          actions: ACTIONS.values.map { |a| public_action(a) },
          workflow: WORKFLOW,
          consent_required: true,
          safe_mode: true,
          non_destructive: true,
          scope_action: 'scan',
          blocked_hosts: BLOCKED_HOSTS,
          blocked_ips: BLOCKED_IPS,
          forbidden_capabilities: ['credential_attempts', 'brute_force', 'exploit', 'malware', 'persistence',
                                   'data_exfiltration', 'destructive_actions', 'write_operations'],
          note: 'Bilgi Toplama Tabanı yalnızca consent=true + authorized=true ve AuthzScope scan kapsamındaki hedefte gerçek, salt-okunur keşif çalıştırır; sahte sonuç üretmez.'
        }
      end

      def playbook
        {
          status: 'ok',
          engine: 'recon_base',
          simulated: false,
          workflow: WORKFLOW,
          actions: ACTIONS.values.map { |a| public_action(a) },
          note: 'Bu iş akışı statik rehberdir; ağa çıkmaz. Gerçek çalıştırma POST /api/recon/run ile consent + authorized + kapsam kapısından geçer.'
        }
      end

      def run(action:, target:, consent:, authorized:, params: {}, scope_check: nil, audit: nil)
        unless truthy?(consent) && truthy?(authorized)
          result = denied('consent_required', 'consent=true ve authorized=true zorunludur', target)
          audit_attempt(audit, action.to_s, target, result)
          return result
        end

        action_key = action.to_s
        meta = ACTIONS[action_key]
        unless meta
          result = error('unknown_action', "bilinmeyen keşif adımı: #{action_key}", target)
          audit_attempt(audit, action_key, target, result)
          return result
        end

        host = target.to_s.strip
        unless valid_target?(host)
          result = error('invalid_target', 'geçerli bir IP/hostname girin', target)
          audit_attempt(audit, action_key, host, result)
          return result
        end
        if blocked_target?(host)
          result = denied('target_blocked', 'link-local/cloud metadata hedefleri engellenir', host)
          audit_attempt(audit, action_key, host, result)
          return result
        end

        unless scope_allowed?(scope_check, host, meta[:required_action])
          result = denied('target_out_of_scope', "hedef #{meta[:required_action]} kapsamında yetkili değil", host)
          audit_attempt(audit, action_key, host, result)
          return result
        end

        started_at = Time.now.utc.iso8601
        data = execute(action_key, host, normalize_params(params))
        status = data[:status].to_s == 'completed' ? 'completed' : 'error'
        result = data.merge(
          status: status,
          engine: 'recon_base',
          action: action_key,
          action_name: meta[:name],
          category: meta[:category],
          target: host,
          mitre: meta[:mitre],
          required_action: meta[:required_action],
          scope_authorized: true,
          consent_recorded: true,
          simulated: false,
          real_execution: status == 'completed',
          started_at: started_at,
          completed_at: Time.now.utc.iso8601,
          note: meta[:safe_note]
        )
        audit_attempt(audit, action_key, host, result)
        result
      rescue StandardError => e
        result = error('recon_base_error', "#{e.class}: #{e.message.to_s[0, 160]}", target)
        audit_attempt(audit, action.to_s, target, result)
        result
      end

      def public_action(a)
        {
          id: a[:id], name: a[:name], category: a[:category],
          description: a[:description], mitre: a[:mitre],
          required_action: a[:required_action], tab: a[:tab],
          default_port: a[:default_port], params: a[:params], safe_note: a[:safe_note]
        }
      end

      def valid_target?(value)
        t = value.to_s.strip
        return false if t.empty? || t.length > 253 || t.match?(/[\s\x00-\x1f\x7f]/)
        begin
          IPAddr.new(t)
          true
        rescue IPAddr::InvalidAddressError
          t.match?(/\A[a-zA-Z0-9]([a-zA-Z0-9.\-]{0,251}[a-zA-Z0-9])?\z/)
        end
      end

      def blocked_target?(value)
        t = value.to_s.strip.downcase
        return true if BLOCKED_HOSTS.include?(t) || BLOCKED_IPS.include?(t)
        candidate = if t.start_with?('::ffff:') && t.include?('.')
                      t.sub(/\A::ffff:/, '')
                    else
                      t
                    end
        ip = IPAddr.new(candidate)
        ip.link_local? || (ip.ipv4? && (ip.to_s == '0.0.0.0' || ip.to_s == '255.255.255.255')) ||
          (ip.ipv6? && ip.to_s == '::')
      rescue IPAddr::InvalidAddressError
        false
      end

      def truthy?(value)
        v = value.is_a?(String) ? value.strip.downcase : value
        TRUTHY.include?(v)
      end

      private

      def public_denied_status
        { simulated: false, real_execution: false }
      end

      def denied(reason, detail, target)
        d = utf8(detail)
        { status: 'denied', reason: reason, error: utf8(reason), detail: d,
          target: utf8(target), simulated: false, real_execution: false }
      end

      def error(reason, detail, target)
        d = utf8(detail)
        { status: 'error', reason: reason, error: reasons_or(reason, d),
          detail: d, target: utf8(target), simulated: false, real_execution: false }
      end

      def reasons_or(reason, detail)
        d = utf8(detail)
        d.empty? ? utf8(reason) : "#{reason}: #{d}"
      end

      def utf8(value, limit = 400)
        s = value.to_s.dup
        unless s.encoding == Encoding::UTF_8
          begin
            s = s.encode('UTF-8', invalid: :replace, undef: :replace, replace: '?')
          rescue EncodingError
            s.force_encoding('UTF-8')
          end
        end
        s = s.scrub('?') unless s.valid_encoding?
        s[0, limit]
      end

      def scope_allowed?(scope_check, target, action)
        return false unless scope_check.respond_to?(:call)
        result = scope_check.call(target, action)
        result = result[0] if result.is_a?(Array)
        result == true
      rescue StandardError
        false
      end

      def notify_audit(audit, payload)
        return unless audit.respond_to?(:call)
        audit.call(payload)
      rescue StandardError
        nil
      end

      def audit_attempt(audit, action_key, host, result)
        payload = {
          action: 'recon_base_run', target: host.to_s,
          result: {
            recon_action: action_key,
            status: (result[:status] || result['status']).to_s,
            reason: result[:reason],
            open_ports: Array(result[:open_ports]).length,
            mitre: result[:mitre]
          }.compact
        }
        notify_audit(audit, payload)
      end

      def normalize_params(params)
        return {} unless params.is_a?(Hash)
        params.each_with_object({}) { |(k, v), out| out[k.to_s] = v }
      end

      def execute(action_key, host, params)
        case action_key
        when 'dns_records' then dns_records(host, params)
        when 'port_discovery' then port_discovery(host, params)
        when 'service_banner' then service_banner(host, params)
        when 'http_fingerprint' then http_fingerprint(host, params)
        when 'tls_fingerprint' then tls_fingerprint(host, params)
        else error('unknown_action', action_key, host)
        end
      end

      # ── DNS ───────────────────────────────────────────────────────
      def dns_records(host, params)
        timeout = clamp_num(params['timeout'], 3.0, 1.0, 8.0)
        records = { A: [], AAAA: [], CNAME: [], MX: [], NS: [], TXT: [], PTR: [] }
        errors = []
        ip_target = ip_literal?(host)

        Resolv::DNS.open do |dns|
          dns.timeouts = timeout
          if ip_target
            reverse = begin
              IPAddr.new(host).reverse
            rescue StandardError
              nil
            end
            if reverse
              begin
                dns.getresources(reverse, Resolv::DNS::Resource::IN::PTR).each do |r|
                  records[:PTR] << r.name.to_s
                end
              rescue StandardError => e
                errors << "PTR: #{e.class}"
              end
            end
          else
            queries = [
              [:A, Resolv::DNS::Resource::IN::A, ->(r) { r.address.to_s }],
              [:AAAA, Resolv::DNS::Resource::IN::AAAA, ->(r) { r.address.to_s }],
              [:CNAME, Resolv::DNS::Resource::IN::CNAME, ->(r) { r.name.to_s }],
              [:MX, Resolv::DNS::Resource::IN::MX, ->(r) { { pref: r.preference, exchange: r.exchange.to_s } }],
              [:NS, Resolv::DNS::Resource::IN::NS, ->(r) { r.name.to_s }],
              [:TXT, Resolv::DNS::Resource::IN::TXT, ->(r) { Array(r.strings).join }]
            ]
            queries.each do |key, klass, extractor|
              begin
                dns.getresources(host, klass).each { |r| records[key] << extractor.call(r) }
              rescue StandardError => e
                errors << "#{key}: #{e.class}"
              end
            end
          end
        end

        records.each_value { |list| list.uniq! }
        count = records.values.sum(&:length)
        {
          status: 'completed',
          domain: host,
          target_type: ip_target ? 'ip' : 'hostname',
          records: records,
          record_count: count,
          errors: errors,
          note: count.zero? ? 'Kayıt dönmedi; bu durum "kayıt yok" veya "NXDOMAIN" olabilir, sahte kayıt üretilmedi.' : nil
        }.compact
      rescue StandardError => e
        error('dns_query_failed', "#{e.class}: #{e.message.to_s[0, 160]}", host)
      end

      # ── TCP port / banner ─────────────────────────────────────────
      def port_discovery(host, params)
        list, invalid = resolve_ports(params['ports'], DEFAULT_PORTS)
        return error('invalid_ports', 'geçerli port listesi girin (1-65535)', host) if invalid
        timeout = clamp_num(params['timeout'], 1.0, 0.2, 3.0)
        open_ports = []
        closed = 0
        filtered = 0
        mutex = Mutex.new
        started = Time.now

        list.each_slice(MAX_THREADS) do |batch|
          threads = batch.map do |port|
            Thread.new do
              state = tcp_state(host, port, timeout)
              mutex.synchronize do
                if state == :open
                  open_ports << { port: port, state: 'open', service: service_name(port) }
                elsif state == :closed
                  closed += 1
                else
                  filtered += 1
                end
              end
            end
          end
          threads.each(&:join)
        end

        {
          status: 'completed',
          target: host,
          scanned_ports: list.length,
          open_ports: open_ports.sort_by { |p| p[:port] },
          open_count: open_ports.length,
          closed_count: closed,
          filtered_count: filtered,
          duration_ms: ((Time.now - started) * 1000).round,
          note: 'Yalnızca TCP connect sonucu; timeout alan portlar filtered/timeout olarak sınıflandı.'
        }
      rescue StandardError => e
        error('port_discovery_failed', "#{e.class}: #{e.message.to_s[0, 160]}", host)
      end

      def service_banner(host, params)
        default = [21, 22, 23, 25, 80, 110, 143, 443, 587, 8080, 8443]
        list, invalid = resolve_ports(params['ports'], default)
        return error('invalid_ports', 'geçerli port listesi girin (1-65535)', host) if invalid
        timeout = clamp_num(params['timeout'], 1.0, 0.2, 3.0)
        services = []
        closed = 0
        mutex = Mutex.new

        list.each_slice(MAX_THREADS) do |batch|
          threads = batch.map do |port|
            Thread.new do
              banner, state = read_banner(host, port, timeout)
              mutex.synchronize do
                if state == :open
                  services << { port: port, service: service_name(port), open: true,
                                banner: banner, banner_present: !banner.to_s.empty? }
                else
                  closed += 1
                end
              end
            end
          end
          threads.each(&:join)
        end

        {
          status: 'completed',
          target: host,
          attempted_ports: list.length,
          open_services: services.sort_by { |s| s[:port] },
          open_count: services.length,
          closed_or_filtered: closed,
          note: 'Banner yalnızca sunucunun kendiliğinden gönderdiği veridir; protokol komutu gönderilmedi.'
        }
      rescue StandardError => e
        error('banner_failed', "#{e.class}: #{e.message.to_s[0, 160]}", host)
      end

      # ── HTTP / TLS ────────────────────────────────────────────────
      def http_fingerprint(host, params)
        scheme = (params['scheme'] || 'http').to_s.strip.downcase
        return error('invalid_scheme', 'scheme http veya https olmalı', host) unless %w[http https].include?(scheme)
        port = clamp_port(params['port'], scheme == 'https' ? 443 : 80)
        path = normalize_path(params['path'])
        timeout = clamp_num(params['timeout'], 5.0, 1.0, 10.0)
        url = build_url(scheme, host, port, path)

        result = nil
        started = Time.now
        return error('http_request_failed', 'TCP bağlantı zaman aşımı veya reddedildi', host) unless tcp_reachable?(host, port, timeout)
        Timeout.timeout(timeout * 2 + 1) do
          http = Net::HTTP.new(host, port)
          http.use_ssl = (scheme == 'https')
          http.verify_mode = OpenSSL::SSL::VERIFY_NONE
          http.open_timeout = timeout
          http.read_timeout = timeout
          http.start do |h|
            headers = { 'User-Agent' => 'NetAnalyzer-Recon/1.0', 'Accept' => '*/*' }
            response = h.request(Net::HTTP::Head.new(path, headers))
            if response.code.to_i == 405 || response.code.to_i == 501
              response = h.request(Net::HTTP::Get.new(path, headers))
            end
            picked = {}
            response.each_header do |key, value|
              k = key.to_s.downcase
              picked[k] = utf8(value, 300) if HTTP_HEADER_WHITELIST.include?(k)
            end
            server = utf8(response['server'].to_s, 160)
            location = utf8(response['location'].to_s, 300)
            result = {
              status: 'completed',
              url: url,
              scheme: scheme,
              host: host,
              port: port,
              path: path,
              status_code: response.code.to_i,
              response_ms: ((Time.now - started) * 1000).round,
              server: server.empty? ? nil : server,
              headers: picked,
              location: location.empty? ? nil : location,
              redirects_to_https: location.start_with?('https://'),
              tls: scheme == 'https',
              body_stored: false
            }.compact
          end
        end
        result
      rescue OpenSSL::SSL::SSLError => e
        error('tls_handshake_failed', "#{e.class}: #{e.message.to_s[0, 160]}", host)
      rescue Timeout::Error, Errno::ECONNREFUSED, Errno::EHOSTUNREACH, Errno::ENETUNREACH,
             SocketError, Net::OpenTimeout, Net::ReadTimeout, EOFError => e
        error('http_request_failed', "#{e.class}: #{e.message.to_s[0, 160]}", host)
      rescue StandardError => e
        error('http_fingerprint_failed', "#{e.class}: #{e.message.to_s[0, 160]}", host)
      end

      def tls_fingerprint(host, params)
        port = clamp_port(params['port'], 443)
        timeout = clamp_num(params['timeout'], 5.0, 1.0, 10.0)
        cert = nil
        protocol = nil
        cipher = nil

        Timeout.timeout(timeout * 2 + 1) do
          tcp = Socket.tcp(host, port, connect_timeout: timeout)
          begin
            ctx = OpenSSL::SSL::SSLContext.new
            ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE
            ssl = OpenSSL::SSL::SSLSocket.new(tcp, ctx)
            ssl.sync_close = true
            ssl.hostname = host unless ip_literal?(host)
            ssl.connect
            protocol = ssl.ssl_version
            cipher = ssl.cipher ? ssl.cipher[0] : nil
            cert = ssl.peer_cert
            ssl.close rescue nil
          ensure
            tcp.close rescue nil
          end
        end

        return error('certificate_unavailable', 'sunucu sertifikası alınamadı', host) unless cert

        san_ext = cert.extensions.find { |ext| ext.oid == 'subjectAltName' }
        san = san_ext ? san_ext.value.to_s.split(/,\s*/).first(50) : []
        now = Time.now
        not_before = cert.not_before.utc.iso8601 rescue nil
        not_after = cert.not_after.utc.iso8601 rescue nil
        days = cert.not_after ? ((cert.not_after - now) / 86_400.0).floor : nil

        {
          status: 'completed',
          target: host,
          port: port,
          subject: utf8(cert.subject.to_a.map { |k, v, _| "#{k}=#{v}" }.join(', ')),
          issuer: utf8(cert.issuer.to_a.map { |k, v, _| "#{k}=#{v}" }.join(', ')),
          serial: cert.serial.to_s(16),
          not_before: not_before,
          not_after: not_after,
          days_remaining: days,
          expired: days ? days.negative? : nil,
          san: san.map { |s| utf8(s, 200) },
          protocol: utf8(protocol, 40),
          cipher: utf8(cipher, 80),
          verified_handshake: true,
          chain_verified: false,
          note: 'Parmak izi amaçlı el sıkışma; sertifika zinciri ve hostname doğrulaması yapılmadı.'
        }.compact
      rescue Timeout::Error, Errno::ECONNREFUSED, Errno::EHOSTUNREACH, Errno::ENETUNREACH,
             SocketError, OpenSSL::SSL::SSLError, EOFError => e
        error('tls_handshake_failed', "#{e.class}: #{e.message.to_s[0, 160]}", host)
      rescue StandardError => e
        error('tls_fingerprint_failed', "#{e.class}: #{e.message.to_s[0, 160]}", host)
      end

      # ── Yardımcılar ───────────────────────────────────────────────
      def resolve_ports(value, defaults)
        raw = value
        return [defaults.dup, false] if raw.nil? || (raw.respond_to?(:empty?) && raw.empty?)

        tokens = raw.is_a?(Array) ? raw : raw.to_s.split(/[,\s]+/)
        ports = []
        tokens.each do |token|
          s = token.to_s.strip
          next if s.empty?
          if s.include?('-')
            a, b = s.split('-', 2).map(&:to_i)
            next unless a.between?(1, 65_535) && b.between?(1, 65_535) && b >= a
            ports.concat((a..b).to_a)
          elsif s.match?(/\A\d+\z/)
            p = s.to_i
            ports << p if p.between?(1, 65_535)
          end
        end
        ports = ports.uniq.first(MAX_PORTS)
        [ports, ports.empty?]
      end

      def tcp_reachable?(host, port, timeout)
        sock = Socket.tcp(host, port, connect_timeout: timeout)
        sock.close rescue nil
        true
      rescue Timeout::Error, Errno::ETIMEDOUT, Errno::ECONNREFUSED, Errno::EHOSTUNREACH,
             Errno::ENETUNREACH, SocketError, IO::TimeoutError, SystemCallError
        false
      end

      def tcp_state(host, port, timeout)
        sock = Socket.tcp(host, port, connect_timeout: timeout)
        sock.close rescue nil
        :open
      rescue Errno::ECONNREFUSED, Errno::EHOSTUNREACH, Errno::ENETUNREACH
        :closed
      rescue Timeout::Error, Errno::ETIMEDOUT, IO::TimeoutError, SocketError, SystemCallError
        :filtered
      end

      def read_banner(host, port, timeout)
        Timeout.timeout(timeout * 2 + 0.5) do
          sock = Socket.tcp(host, port, connect_timeout: timeout)
          begin
            data = nil
            begin
              Timeout.timeout(timeout) { data = sock.readpartial(256) }
            rescue Timeout::Error, EOFError, IOError
              data = nil
            end
            banner = data.to_s.encode('UTF-8', invalid: :replace, undef: :replace, replace: '?')
                          .gsub(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/, ' ').gsub(/\s+/, ' ').strip[0, 200]
            [:open, banner.to_s.empty? ? nil : banner]
          ensure
            sock.close rescue nil
          end
        end
      rescue Errno::ECONNREFUSED, Errno::EHOSTUNREACH, Errno::ENETUNREACH, Timeout::Error,
             Errno::ETIMEDOUT, IO::TimeoutError, SocketError, SystemCallError
        [nil, :closed]
      end

      def service_name(port)
        SERVICE_NAMES[port] || 'unknown'
      end

      def ip_literal?(value)
        IPAddr.new(value.to_s)
        true
      rescue IPAddr::InvalidAddressError
        false
      end

      def clamp_num(value, default, min, max)
        num = value.nil? || value.to_s.strip.empty? ? default : value.to_f
        return default if num.nan? || num.infinite?
        num.clamp(min, max)
      end

      def clamp_port(value, default)
        num = value.to_s.strip.empty? ? default : value.to_i
        num.between?(1, 65_535) ? num : default
      end

      def normalize_path(value)
        path = value.to_s.strip
        return '/' if path.empty?
        return '/' unless path.start_with?('/') && !path.match?(/[\r\n\x00]/) && path.length <= 512
        path
      end

      def build_url(scheme, host, port, path)
        h = host.include?(':') && !host.start_with?('[') ? "[#{host}]" : host
        default_port = scheme == 'https' ? 443 : 80
        port_part = port == default_port ? '' : ":#{port}"
        "#{scheme}://#{h}#{port_part}#{path}"
      end
    end
  end
end
