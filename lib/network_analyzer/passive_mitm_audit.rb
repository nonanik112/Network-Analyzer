# encoding: UTF-8
# lib/network_analyzer/passive_mitm_audit.rb
# Pasif / salt-okunur MITM tespit ve dayanıklılık denetimi.
#
# Sınırlar:
# - Trafiği değiştirmez, yönlendirmez, ARP zehirlemez, proxy kurmaz, sertifika yüklemez.
# - Yalnızca ARP tablosunu okur, gateway/DNS ayarlarını okur, HTTPS uçlarına salt-okunur
#   TLS bağlantısı ve HEAD isteği yapar.
# - Aynı IP'ye birden fazla MAC (ARP duplicate IP) tespit ederse bulgu üretir.
# - HSTS başlığı, sertifika zinciri/self-signed/süre ve hostname doğrulaması yapılır.
# - Gerçek gateway/DNS, yapılandırılmış beklenen değerlerle karşılaştırılır; beklenti yoksa
#   sahte uyumsuzluk üretilmez.
# - consent=true + authorized=true + AuthzScope('mitm') zorunludur; link-local/metadata/
#   IPv4-mapped hedefler fail-closed engellenir.
# - Her deneme denetim kaydına yazılabilir.
require 'json'
require 'time'
require 'uri'
require 'ipaddr'
require 'resolv'
require 'socket'
require 'openssl'
require 'net/http'
require 'timeout'
require 'open3'
require_relative 'executable_finder'
require 'securerandom'

module NetworkAnalyzer
  module PassiveMitmAudit
    CONFIG_FILE = ENV['NETANALYZER_MITM_EXPECTATIONS'] ||
                  File.expand_path('../../config/mitm_expectations.json', __dir__)
    TRUTHY = [true, 1, '1', 'true', 'yes', 'on', 'evet'].freeze
    HSTS_MIN_MAX_AGE = 15_552_000 # 180 gün
    MIN_MONITOR_INTERVAL = 15
    MAX_MONITOR_INTERVAL = 3600
    SEVERITY_RANK = { 'critical' => 0, 'high' => 1, 'medium' => 2, 'low' => 3, 'info' => 4 }.freeze
    BLOCKED_HOSTS = %w[
      metadata.google.internal metadata.azure.internal metadata.tencentyun.com
      metadata.oraclecloud.com metadata.azure.com metadata
    ].freeze

    SAFETY_NOTE = 'Bu modül pasif/salt-okunurdur; ARP tablosu, gateway/DNS ayarları ve HTTPS ' \
                  'yanıtları yalnızca okunur. Trafik değiştirilmez, yönlendirilmez, ARP zehirlenmez.'

    @monitor_mutex = Mutex.new
    @monitor = nil

    class << self
      def reset!
        stop_monitor rescue nil
        @monitor_mutex.synchronize { @monitor = nil }
      end

      def truthy?(value)
        v = value.is_a?(String) ? value.strip.downcase : value
        TRUTHY.include?(v)
      end

      def status
        exp = load_expectations
        mon = monitor_status
        {
          available: true,
          passive_only: true,
          read_only: true,
          no_traffic_modification: true,
          no_redirect: true,
          config_path: CONFIG_FILE,
          config_loaded: exp[:loaded],
          expected_gateways: exp[:expected_gateways],
          expected_dns: exp[:expected_dns],
          monitored_endpoints: Array(exp[:monitored_endpoints]).map { |e| endpoint_url(e) },
          monitor_interval_sec: exp[:monitor_interval_sec],
          monitor: mon,
          checks: [
            'ARP duplicate IP -> multiple MAC',
            'HSTS başlığı ve max-age',
            'Sertifika zinciri / self-signed / süre / hostname',
            'Gerçek gateway ve DNS ile beklenen değer karşılaştırması'
          ],
          simulated: false,
          safety_note: SAFETY_NOTE
        }
      end

      def load_expectations(path: CONFIG_FILE)
        return { loaded: false, reason: 'config_missing', path: path, expected_gateways: [],
                 expected_dns: [], monitored_endpoints: [], monitor_interval_sec: 60 } unless File.file?(path)
        data = JSON.parse(File.read(path, encoding: 'UTF-8'))
        return { loaded: false, reason: 'invalid_config_format', path: path, expected_gateways: [],
                 expected_dns: [], monitored_endpoints: [], monitor_interval_sec: 60 } unless data.is_a?(Hash)
        interval = data['monitor_interval_sec'].to_i
        interval = 60 if interval <= 0
        interval = [[interval, MIN_MONITOR_INTERVAL].max, MAX_MONITOR_INTERVAL].min
        {
          loaded: true,
          path: path,
          expected_gateways: Array(data['expected_gateways']).map { |x| x.to_s.strip }.reject(&:empty?).uniq,
          expected_dns: Array(data['expected_dns']).map { |x| x.to_s.strip }.reject(&:empty?).uniq,
          monitored_endpoints: Array(data['monitored_endpoints']).map { |e| endpoint_url(e) }.reject(&:empty?).uniq,
          monitor_interval_sec: interval
        }
      rescue JSON::ParserError => e
        { loaded: false, reason: "invalid_json: #{e.message[0, 120]}", path: path, expected_gateways: [],
          expected_dns: [], monitored_endpoints: [], monitor_interval_sec: 60 }
      rescue => e
        { loaded: false, reason: "load_error: #{e.message[0, 120]}", path: path, expected_gateways: [],
          expected_dns: [], monitored_endpoints: [], monitor_interval_sec: 60 }
      end

      def endpoint_url(entry)
        return entry.to_s.strip if entry.is_a?(String)
        if entry.is_a?(Hash)
          (entry['url'] || entry[:url] || entry['endpoint'] || entry[:endpoint]).to_s.strip
        else
          ''
        end
      end

      def blocked_host?(host)
        h = host.to_s.strip.downcase.delete('[]')
        return true if h.empty? || BLOCKED_HOSTS.include?(h)
        begin
          ip = IPAddr.new(h)
          return true if ip.ipv4_mapped?
          return true if ip.link_local?
          return true if ip.ipv6? && ip.to_string.downcase.start_with?('fe80')
          return true if ip.ipv4? && (ip.to_i == 0 || ip.to_s == '169.254.169.254')
        rescue IPAddr::InvalidAddressError
          # hostname
        end
        false
      end

      def resolve_blocked?(host)
        Resolv.getaddresses(host.to_s).any? do |addr|
          ip = IPAddr.new(addr)
          (ip.ipv4_mapped?) || ip.link_local? ||
            (ip.ipv4? && ip.to_s == '169.254.169.254') ||
            (ip.ipv4? && ip.to_i == 0) ||
            (ip.ipv6? && ip.to_string.downcase.start_with?('fe80'))
        end
      rescue
        false
      end

      def normalize_mac(value)
        mac = value.to_s.strip.tr('-', ':').upcase
        return nil unless mac.match?(/\A([0-9A-F]{2}:){5}[0-9A-F]{2}\z/)
        return nil if %w[00:00:00:00:00:00 FF:FF:FF:FF:FF:FF].include?(mac)
        first = mac[0, 2].to_i(16)
        return nil if (first & 1) == 1 # multicast/broadcast
        mac
      end

      def parse_arp_table(text)
        entries = []
        text.to_s.each_line do |line|
          next if line.match?(/incomplete/i)
          if (m = line.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\s+(?:dev\s+(\S+)\s+)?(?:lladdr\s+)?([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})/))
            ip = m[1]
            iface = m[2]
            mac = normalize_mac(m[3])
            if mac
              entries << { ip: ip, mac: mac, interface: iface }
              next
            end
          end
          if (m = line.match(/\((\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})/))
            mac = normalize_mac(m[2])
            entries << { ip: m[1], mac: mac, interface: nil } if mac
          end
        end
        grouped = entries.group_by { |e| e[:ip] }
        duplicates = grouped.each_with_object([]) do |(ip, rows), out|
          macs = rows.map { |r| r[:mac] }.uniq
          next unless macs.length > 1
          out << {
            ip: ip,
            macs: macs,
            interfaces: rows.map { |r| r[:interface] }.compact.uniq,
            entry_count: rows.length,
            detail: "Aynı IP (#{ip}) ARP tablosunda #{macs.length} farklı MAC adresiyle görünüyor."
          }
        end
        { entries: entries, duplicates: duplicates, duplicate_count: duplicates.length }
      end

      def read_arp_text
        cmd = if Gem.win_platform?
                ['arp', '-a']
              elsif (ip_info = NetworkAnalyzer::ExecutableFinder.probe('ip'))[:available]
                [ip_info[:path], 'neigh', 'show']
              else
                ['arp', '-an']
              end
        out, err, status = Timeout.timeout(10) { Open3.capture3(*cmd) }
        if status.success? || !out.to_s.strip.empty?
          { text: out.to_s, command: cmd.join(' '), error: nil }
        else
          { text: '', command: cmd.join(' '), error: (err.to_s.strip.empty? ? 'arp_command_failed' : err.to_s[0, 160]) }
        end
      rescue => e
        { text: '', command: nil, error: "#{e.class}: #{e.message.to_s[0, 140]}" }
      end

      def read_gateway_dns
        gateway = nil
        dns = []
        source = nil
        if Gem.win_platform?
          ps = <<~PS
            $gw = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1 -ExpandProperty NextHop)
            $dns = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { $_.ServerAddresses } | Where-Object { $_ } | Select-Object -Unique)
            "GW=" + ($gw -join ',')
            "DNS=" + ($dns -join ',')
          PS
          out, _err, _st = Timeout.timeout(12) do
            Open3.capture3('powershell', '-NoProfile', '-NonInteractive', '-Command', ps)
          end
          out.to_s.each_line do |line|
            gateway = line.split('=', 2)[1].to_s.strip if line.start_with?('GW=')
            dns = line.split('=', 2)[1].to_s.split(',').map(&:strip).reject(&:empty?) if line.start_with?('DNS=')
          end
          gateway = nil if gateway.to_s.empty?
          source = 'powershell_netroute_dnsclient'
        elsif RUBY_PLATFORM =~ /darwin/i
          out, _err, _st = Timeout.timeout(10) { Open3.capture3('route', '-n', 'get', 'default') }
          gateway = out.to_s[/gateway:\s*(\S+)/, 1]
          resolv = File.file?('/etc/resolv.conf') ? File.read('/etc/resolv.conf') : ''
          dns = resolv.scan(/^\s*nameserver\s+(\S+)/).flatten
          source = 'route_get_default_resolv_conf'
        else
          begin
            ip_info = NetworkAnalyzer::ExecutableFinder.probe('ip')
            if ip_info[:available]
              out, _err, _st = Timeout.timeout(8) { Open3.capture3(ip_info[:path], 'route', 'show', 'default') }
              gateway = out.to_s[/default\s+via\s+(\S+)/, 1]
            end
          rescue
            gateway = nil
          end
          resolv = File.file?('/etc/resolv.conf') ? File.read('/etc/resolv.conf') : ''
          dns = resolv.scan(/^\s*nameserver\s+(\S+)/).flatten
          source = 'ip_route_resolv_conf'
        end
        dns = dns.map { |d| d.to_s.strip }.reject(&:empty?).uniq
        {
          gateway: gateway.to_s.empty? ? nil : gateway.to_s,
          dns_servers: dns,
          source: source,
          gateway_available: !gateway.to_s.empty?,
          dns_available: !dns.empty?,
          error: nil
        }
      rescue => e
        { gateway: nil, dns_servers: [], source: nil, gateway_available: false,
          dns_available: false, error: "#{e.class}: #{e.message.to_s[0, 160]}" }
      end

      def compare_network(actual_gateway:, dns_servers:, expectations:)
        exp_gw = Array(expectations[:expected_gateways]).map(&:to_s)
        exp_dns = Array(expectations[:expected_dns]).map(&:to_s)
        actual_dns = Array(dns_servers).map(&:to_s).reject(&:empty?).uniq

        if exp_gw.empty?
          gw = { status: 'not_configured', mismatch: false, actual: actual_gateway, expected: [],
                 detail: 'Beklenen gateway yapılandırılmadı; uyumsuzluk iddiası üretilmedi.' }
        else
          mismatch = actual_gateway.to_s.empty? || !exp_gw.include?(actual_gateway.to_s)
          gw = { status: mismatch ? 'mismatch' : 'match', mismatch: mismatch,
                 actual: actual_gateway, expected: exp_gw,
                 detail: mismatch ? "Gerçek gateway (#{actual_gateway || 'bilinmiyor'}) beklenen listede değil." : 'Gerçek gateway beklenen değerle eşleşiyor.' }
        end

        if exp_dns.empty?
          dns = { status: 'not_configured', mismatch: false, actual: actual_dns, expected: [],
                  detail: 'Beklenen DNS yapılandırılmadı; uyumsuzluk iddiası üretilmedi.' }
        else
          mismatch = actual_dns.empty? || actual_dns.sort != exp_dns.sort
          dns = { status: mismatch ? 'mismatch' : 'match', mismatch: mismatch,
                  actual: actual_dns, expected: exp_dns,
                  detail: mismatch ? 'Gerçek DNS sunucuları beklenen listeyle eşleşmiyor.' : 'Gerçek DNS sunucuları beklenen değerlerle eşleşiyor.' }
        end
        { gateway: gw, dns: dns }
      end

      def parse_hsts(header)
        return { present: false, value: nil, max_age: nil, include_subdomains: false, preload: false } if header.to_s.strip.empty?
        value = header.to_s.strip
        max_age = value[/max-age\s*=\s*"?(\d+)"?/i, 1]
        {
          present: true,
          value: value,
          max_age: max_age ? max_age.to_i : nil,
          include_subdomains: value.match?(/includeSubDomains/i),
          preload: value.match?(/preload/i)
        }
      end

      def probe_https_endpoint(url, timeout: 5, ca_file: nil)
        parsed = endpoint_url(url)
        uri = begin
          URI.parse(parsed)
        rescue URI::InvalidURIError
          nil
        end
        unless uri && uri.scheme.to_s.downcase == 'https' && !uri.host.to_s.empty?
          return { status: 'error', error: 'endpoint_https_required', url: parsed, findings: [] }
        end
        host = uri.host.to_s.downcase
        if blocked_host?(host) || resolve_blocked?(host)
          return { status: 'denied', error: 'target_blocked', url: parsed, host: host, findings: [] }
        end
        port = (uri.port || 443).to_i
        path = uri.request_uri.to_s.empty? ? '/' : uri.request_uri.to_s
        cert = nil
        chain = []
        tls_error = nil
        tcp = nil
        ssl = nil
        begin
          Timeout.timeout(timeout) do
            tcp = TCPSocket.new(host, port)
            ctx = OpenSSL::SSL::SSLContext.new
            ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE
            ssl = OpenSSL::SSL::SSLSocket.new(tcp, ctx)
            ssl.hostname = host unless host.match?(/\A[\d.]+\z/) || host.include?(':')
            ssl.sync_close = true
            ssl.connect
            cert = ssl.peer_cert
            chain = ssl.peer_cert_chain || (cert ? [cert] : [])
          end
        rescue => e
          tls_error = "#{e.class}: #{e.message.to_s[0, 180]}"
        ensure
          begin; ssl&.close; rescue; nil; end
          begin; tcp&.close; rescue; nil; end
        end

        findings = []
        now = Time.now
        cert_info = nil
        if cert
          store = OpenSSL::X509::Store.new
          begin; store.set_default_paths; rescue; nil; end
          begin; store.add_file(ca_file) if ca_file && File.file?(ca_file); rescue; nil; end
          verified = begin
            store.verify(cert, chain)
          rescue
            false
          end
          verify_error = verified ? nil : (store.error_string.to_s.empty? ? 'certificate_verify_failed' : store.error_string.to_s)
          hostname_valid = begin
            OpenSSL::SSL.verify_certificate_identity(cert, host)
          rescue
            false
          end
          not_before = cert.not_before
          not_after = cert.not_after
          expired = now > not_after || now < not_before
          self_signed = cert.subject.to_s == cert.issuer.to_s
          cert_info = {
            subject: cert.subject.to_s,
            issuer: cert.issuer.to_s,
            serial: cert.serial.to_s,
            not_before: not_before.utc.iso8601,
            not_after: not_after.utc.iso8601,
            expired: expired,
            days_remaining: expired ? 0 : ((not_after - now) / 86_400.0).floor,
            self_signed: self_signed,
            chain_valid: verified,
            hostname_valid: hostname_valid,
            verify_error: verify_error,
            chain_length: chain.length
          }
          observed = now.utc.iso8601
          if expired
            findings << { type: 'cert_expired', severity: 'critical', target: host,
                          detail: "Sertifika süresi geçmiş veya henüz geçerli değil (bitiş: #{not_after.utc.iso8601}).",
                          observed_at: observed, evidence: { not_before: cert_info[:not_before], not_after: cert_info[:not_after] } }
          end
          if self_signed
            findings << { type: 'cert_self_signed', severity: 'high', target: host,
                          detail: 'Sunucu kendinden imzalı sertifika sunuyor.', observed_at: observed,
                          evidence: { subject: cert_info[:subject], issuer: cert_info[:issuer] } }
          elsif !verified
            findings << { type: 'cert_chain_invalid', severity: 'high', target: host,
                          detail: "Sertifika zinciri doğrulanamadı: #{verify_error}", observed_at: observed,
                          evidence: { verify_error: verify_error, chain_length: chain.length } }
          end
          unless hostname_valid
            findings << { type: 'cert_hostname_mismatch', severity: 'high', target: host,
                          detail: 'Sertifika sunucu adıyla eşleşmiyor.', observed_at: observed,
                          evidence: { host: host, subject: cert_info[:subject] } }
          end
        end

        hsts = { present: false, value: nil, max_age: nil, include_subdomains: false, preload: false, status: 'unavailable' }
        http_status = nil
        hsts_error = nil
        begin
          Timeout.timeout(timeout + 1) do
            http = Net::HTTP.new(host, port)
            http.use_ssl = true
            http.verify_mode = OpenSSL::SSL::VERIFY_NONE
            http.open_timeout = timeout
            http.read_timeout = timeout
            res = http.start { |h| h.request(Net::HTTP::Head.new(path)) }
            http_status = res.code.to_i
            parsed_hsts = parse_hsts(res['strict-transport-security'])
            hsts = parsed_hsts.merge(status: 'checked')
          end
        rescue => e
          hsts_error = "#{e.class}: #{e.message.to_s[0, 140]}"
        end

        if hsts[:status] == 'checked'
          observed = now.utc.iso8601
          if !hsts[:present]
            findings << { type: 'hsts_missing', severity: 'medium', target: host,
                          detail: 'HTTPS yanıtında Strict-Transport-Security başlığı yok.',
                          observed_at: observed, evidence: { http_status: http_status, header: nil } }
          elsif hsts[:max_age].nil? || hsts[:max_age].to_i <= 0
            findings << { type: 'hsts_invalid', severity: 'medium', target: host,
                          detail: 'HSTS başlığı geçerli max-age içermiyor.', observed_at: observed,
                          evidence: { http_status: http_status, header: hsts[:value] } }
          elsif hsts[:max_age].to_i < HSTS_MIN_MAX_AGE
            findings << { type: 'hsts_short_max_age', severity: 'low', target: host,
                          detail: "HSTS max-age önerilen 180 günden kısa (#{hsts[:max_age]} sn).",
                          observed_at: observed, evidence: { http_status: http_status, max_age: hsts[:max_age] } }
          end
        end

        status = if cert.nil? && tls_error
                   'error'
                 else
                   'completed'
                 end
        {
          status: status,
          url: parsed,
          host: host,
          port: port,
          path: path,
          tls_error: tls_error,
          http_status: http_status,
          hsts: hsts.merge(error: hsts_error),
          certificate: cert_info,
          findings: findings,
          passive_only: true,
          observed_at: now.utc.iso8601,
          error: (status == 'error' ? tls_error : nil)
        }.compact
      rescue => e
        { status: 'error', url: endpoint_url(url), error: "#{e.class}: #{e.message.to_s[0, 180]}", findings: [] }
      end

      def audit_once(target: '127.0.0.1', endpoints: nil, consent: false, authorized: false,
                     scope_check: nil, audit: nil, arp_provider: nil, gateway_provider: nil,
                     dns_provider: nil, http_probe: nil, expectations: nil, arp_text: nil,
                     ca_file: nil, task_id: nil, audit_action: 'mitm_audit')
        now = Time.now
        attempt = lambda do |result|
          audit_attempt(audit, action: audit_action, target: (result[:target] || target).to_s,
                        task_id: task_id,
                        result: result.slice(:status, :reason, :findings_count, :counts))
        end
        target_name = target.to_s.strip
        target_name = '127.0.0.1' if target_name.empty?
        unless truthy?(consent) && truthy?(authorized)
          res = denied('consent_required', 'consent=true ve authorized=true zorunludur', target_name)
          attempt.call(res)
          return res
        end
        if blocked_host?(target_name) || resolve_blocked?(target_name)
          res = denied('target_blocked', 'Link-local/cloud metadata/IPv4-mapped hedef engellendi.', target_name)
          attempt.call(res)
          return res
        end
        unless scope_check.respond_to?(:call)
          res = denied('scope_check_unavailable', 'AuthzScope kapsam kapısı yok; fail-closed.', target_name)
          attempt.call(res)
          return res
        end
        scoped_target = begin
          scope_check.call(target_name, 'mitm')
        rescue StandardError
          false
        end
        unless scoped_target
          res = denied('target_out_of_scope', 'Hedef yetkin kapsamda değil; fail-closed.', target_name)
          attempt.call(res)
          return res
        end

        exp = expectations || load_expectations
        endpoint_list = endpoints.nil? ? Array(exp[:monitored_endpoints]) : Array(endpoints)
        endpoint_list = endpoint_list.map { |e| endpoint_url(e) }.map(&:strip).reject(&:empty?).uniq
        parsed_endpoints = []
        endpoint_list.each do |ep|
          uri = begin
            URI.parse(ep)
          rescue URI::InvalidURIError
            nil
          end
          unless uri && uri.scheme.to_s.downcase == 'https' && !uri.host.to_s.empty?
            res = denied('invalid_endpoint', "Endpoint https URL olmalıdır: #{ep.to_s[0, 120]}", target_name)
            attempt.call(res)
            return res
          end
          host = uri.host.to_s.downcase
          if blocked_host?(host) || resolve_blocked?(host)
            res = denied('endpoint_blocked', 'Endpoint link-local/metadata/IPv4-mapped hedefe çözümleniyor.', host)
            attempt.call(res)
            return res
          end
          scoped = begin
            scope_check.call(host, 'mitm')
          rescue StandardError
            false
          end
          unless scoped
            res = denied('endpoint_out_of_scope', 'Endpoint yetkili kapsamda değil; fail-closed.', host)
            attempt.call(res)
            return res
          end
          parsed_endpoints << ep
        end

        # ARP (salt-okunur)
        arp_data = if arp_text
                     { text: arp_text.to_s, error: nil }
                   elsif arp_provider.respond_to?(:call)
                     text = arp_provider.call
                     text.is_a?(Hash) ? text : { text: text.to_s, error: nil }
                   else
                     read_arp_text
                   end
        arp_parsed = parse_arp_table(arp_data[:text])
        arp_error = arp_data[:error]
        arp_findings = arp_parsed[:duplicates].map do |dup|
          {
            type: 'arp_duplicate_ip', severity: 'high', target: dup[:ip],
            detail: dup[:detail], macs: dup[:macs], interfaces: dup[:interfaces],
            observed_at: now.utc.iso8601, evidence: { macs: dup[:macs], interfaces: dup[:interfaces] }
          }
        end

        # Gateway / DNS (salt-okunur)
        gateway_info = if gateway_provider.respond_to?(:call)
                         { gateway: gateway_provider.call, error: nil }
                       else
                         read_gateway_dns
                       end
        dns_servers = if dns_provider.respond_to?(:call)
                        Array(dns_provider.call).map(&:to_s)
                      else
                        Array(gateway_info[:dns_servers])
                      end
        actual_gateway = gateway_info[:gateway].to_s.empty? ? nil : gateway_info[:gateway].to_s
        comparison = compare_network(actual_gateway: actual_gateway, dns_servers: dns_servers, expectations: exp)
        net_findings = []
        if comparison[:gateway][:mismatch]
          net_findings << {
            type: 'gateway_mismatch', severity: 'high', target: target_name,
            detail: comparison[:gateway][:detail], observed_at: now.utc.iso8601,
            evidence: { actual: actual_gateway, expected: comparison[:gateway][:expected] }
          }
        end
        if comparison[:dns][:mismatch]
          net_findings << {
            type: 'dns_mismatch', severity: 'high', target: target_name,
            detail: comparison[:dns][:detail], observed_at: now.utc.iso8601,
            evidence: { actual: dns_servers, expected: comparison[:dns][:expected] }
          }
        end

        # HTTPS uçları (salt-okunur TLS + HEAD)
        endpoint_results = parsed_endpoints.map do |ep|
          if http_probe.respond_to?(:call)
            probe = http_probe.call(ep)
            probe.is_a?(Hash) ? probe : { status: 'error', url: ep, error: 'invalid_probe_result', findings: [] }
          else
            probe_https_endpoint(ep, ca_file: ca_file)
          end
        end
        endpoint_findings = endpoint_results.flat_map do |pr|
          Array(pr[:findings]).map do |f|
            f.is_a?(Hash) ? f.merge(observed_at: f[:observed_at] || pr[:observed_at] || now.utc.iso8601) : f
          end
        end

        findings = (arp_findings + net_findings + endpoint_findings).sort_by do |f|
          [SEVERITY_RANK[f[:severity].to_s].to_i, f[:type].to_s, f[:target].to_s]
        end
        counts = %w[critical high medium low info].each_with_object({}) do |sev, h|
          h[sev] = findings.count { |f| f[:severity].to_s == sev }
        end

        result = {
          status: 'completed',
          target: target_name,
          audited_at: now.utc.iso8601,
          passive_only: true,
          read_only: true,
          no_traffic_modification: true,
          no_redirect: true,
          arp: {
            entries_count: arp_parsed[:entries].length,
            entries: arp_parsed[:entries].first(200),
            duplicates: arp_parsed[:duplicates],
            duplicate_count: arp_parsed[:duplicate_count],
            error: arp_error
          },
          gateway: {
            actual: actual_gateway,
            expected: comparison[:gateway][:expected],
            status: comparison[:gateway][:status],
            mismatch: comparison[:gateway][:mismatch],
            detail: comparison[:gateway][:detail],
            source: gateway_info[:source],
            error: gateway_info[:error]
          },
          dns: {
            servers: dns_servers,
            expected: comparison[:dns][:expected],
            status: comparison[:dns][:status],
            mismatch: comparison[:dns][:mismatch],
            detail: comparison[:dns][:detail],
            error: gateway_info[:error]
          },
          endpoints: endpoint_results,
          findings: findings,
          findings_count: findings.length,
          counts: counts,
          simulated: false,
          source: 'passive_mitm_audit',
          safety_note: SAFETY_NOTE,
          note: findings.empty? ? 'Pasif denetim tamamlandı; gerçek gözlemlerde bulgu bulunmadı. Bu "güvenli" hükmü değildir.' : 'Gerçek pasif gözlemlerden bulgu üretildi; trafiğe müdahale edilmedi.'
        }
        attempt.call(result)
        result
      rescue => e
        err = error_result('audit_failed', "#{e.class}: #{e.message.to_s[0, 200]}", target_name)
        attempt.call(err)
        err
      end

      def start_monitor(consent: false, authorized: false, target: '127.0.0.1', endpoints: nil,
                        interval: nil, scope_check: nil, audit: nil, on_result: nil,
                        arp_provider: nil, gateway_provider: nil, dns_provider: nil,
                        http_probe: nil, expectations: nil, arp_text: nil,
                        min_interval: MIN_MONITOR_INTERVAL,
                        audit_action: 'mitm_monitor')
        unless truthy?(consent) && truthy?(authorized)
          res = denied('consent_required', 'consent=true ve authorized=true zorunludur', target.to_s)
          audit_attempt(audit, action: audit_action, target: target.to_s, result: res.slice(:status, :reason))
          return res
        end
        exp = expectations || load_expectations
        target_name = target.to_s.strip
        target_name = '127.0.0.1' if target_name.empty?
        if blocked_host?(target_name) || resolve_blocked?(target_name)
          res = denied('target_blocked', 'Hedef engellendi.', target_name)
          audit_attempt(audit, action: audit_action, target: target_name, result: res.slice(:status, :reason))
          return res
        end
        unless scope_check.respond_to?(:call)
          res = denied('scope_check_unavailable', 'AuthzScope kapsam kapısı yok; fail-closed.', target_name)
          audit_attempt(audit, action: audit_action, target: target_name, result: res.slice(:status, :reason))
          return res
        end
        scoped = begin
          scope_check.call(target_name, 'mitm')
        rescue StandardError
          false
        end
        unless scoped
          res = denied('target_out_of_scope', 'Hedef yetkili kapsamda değil; fail-closed.', target_name)
          audit_attempt(audit, action: audit_action, target: target_name, result: res.slice(:status, :reason))
          return res
        end
        endpoint_list = endpoints.nil? ? Array(exp[:monitored_endpoints]) : Array(endpoints)
        endpoint_urls = endpoint_list.map { |e| endpoint_url(e) }.map(&:strip).reject(&:empty?).uniq
        interval_sec = (interval || exp[:monitor_interval_sec] || 60).to_f
        interval_sec = [[interval_sec, min_interval.to_f].max, MAX_MONITOR_INTERVAL.to_f].min

        mon = @monitor_mutex.synchronize do
          if @monitor && @monitor[:active]
            return { status: 'already_running', monitor_id: @monitor[:monitor_id], interval_sec: @monitor[:interval_sec],
                     simulated: false }
          end
          info = {
            monitor_id: SecureRandom.hex(5),
            active: true,
            cancel: false,
            interval_sec: interval_sec,
            started_at: Time.now.utc.iso8601,
            target: target_name,
            endpoints: endpoint_urls,
            runs: 0,
            last_result_at: nil,
            last_findings_count: nil,
            last_error: nil
          }
          thread = Thread.new do
            begin
              until @monitor_mutex.synchronize { @monitor.nil? || @monitor[:cancel] }
                result = audit_once(
                  target: target_name, endpoints: endpoint_urls, consent: true, authorized: true,
                  scope_check: scope_check, audit: audit, expectations: exp,
                  arp_provider: arp_provider, gateway_provider: gateway_provider,
                  dns_provider: dns_provider, http_probe: http_probe, arp_text: arp_text,
                  audit_action: audit_action
                )
                if result[:status] == 'completed'
                  on_result.call(result) if on_result.respond_to?(:call)
                end
                @monitor_mutex.synchronize do
                  if @monitor
                    @monitor[:runs] += 1
                    @monitor[:last_result_at] = Time.now.utc.iso8601
                    @monitor[:last_findings_count] = result[:findings_count].to_i
                    @monitor[:last_error] = result[:status] == 'completed' ? nil : result[:reason].to_s
                  end
                end
                wait = interval_sec
                waited = 0.0
                while waited < wait
                  break if @monitor_mutex.synchronize { @monitor.nil? || @monitor[:cancel] }
                  step = [0.2, wait - waited].min
                  sleep(step)
                  waited += step
                end
              end
            rescue => e
              @monitor_mutex.synchronize { @monitor[:last_error] = "#{e.class}: #{e.message.to_s[0, 160]}" if @monitor }
            ensure
              @monitor_mutex.synchronize do
                @monitor[:active] = false if @monitor && @monitor[:monitor_id] == info[:monitor_id]
              end
            end
          end
          info[:thread] = thread
          @monitor = info
          info
        end
        audit_attempt(audit, action: audit_action, target: target_name,
                      result: { status: 'started', interval_sec: interval_sec, endpoints: endpoint_urls.length })
        {
          status: 'started',
          monitor_id: mon[:monitor_id],
          interval_sec: interval_sec,
          target: target_name,
          endpoints: endpoint_urls,
          passive_only: true,
          no_traffic_modification: true,
          simulated: false
        }
      end

      def stop_monitor(audit: nil)
        info = @monitor_mutex.synchronize do
          return { status: 'not_running', simulated: false } unless @monitor && @monitor[:active]
          @monitor[:cancel] = true
          thread = @monitor[:thread]
          @monitor.dup.merge(thread: thread)
        end
        thread = info[:thread]
        if thread
          thread.join(2.0)
          thread.kill if thread.alive?
        end
        @monitor_mutex.synchronize do
          @monitor[:active] = false if @monitor
        end
        audit_attempt(audit, action: 'mitm_monitor_stop', target: info[:target].to_s,
                      result: { status: 'stopped', monitor_id: info[:monitor_id] })
        { status: 'stopped', monitor_id: info[:monitor_id], simulated: false }
      end

      def monitor_status
        @monitor_mutex.synchronize do
          return { active: false, simulated: false } unless @monitor
          {
            active: !!@monitor[:active],
            monitor_id: @monitor[:monitor_id],
            interval_sec: @monitor[:interval_sec],
            started_at: @monitor[:started_at],
            target: @monitor[:target],
            endpoints: @monitor[:endpoints],
            runs: @monitor[:runs].to_i,
            last_result_at: @monitor[:last_result_at],
            last_findings_count: @monitor[:last_findings_count],
            last_error: @monitor[:last_error],
            simulated: false
          }
        end
      end

      def audit_attempt(audit, payload)
        return unless audit.respond_to?(:call)
        audit.call(payload)
      rescue StandardError
        nil
      end

      def denied(reason, detail, target)
        { status: 'denied', reason: reason, error: reason, detail: detail, target: target,
          findings: [], findings_count: 0, counts: {}, simulated: false,
          passive_only: true, safety_note: SAFETY_NOTE }
      end

      def error_result(reason, detail, target)
        { status: 'error', reason: reason, error: reason, detail: detail, target: target,
          findings: [], findings_count: 0, counts: {}, simulated: false,
          passive_only: true, safety_note: SAFETY_NOTE }
      end
    end
  end
end
