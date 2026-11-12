# lib/network_analyzer/dns.rb
require 'resolv'
require 'socket'
require 'timeout'

module NetworkAnalyzer
  class DNS
    COMMON_DNS_SERVERS = {
      'Google' => ['8.8.8.8', '8.8.4.4'],
      'Cloudflare' => ['1.1.1.1', '1.0.0.1'],
      'OpenDNS' => ['208.67.222.222', '208.67.220.220'],
      'Quad9' => ['9.9.9.9', '149.112.112.112'],
      'AdGuard' => ['94.140.14.14', '94.140.15.15']
    }.freeze
    
    TEST_DOMAINS = [
      'google.com',
      'cloudflare.com',
      'github.com',
      'example.com',
      'reddit.com'
    ].freeze
    
    DNSSEC_ALGORITHMS = {
      1 => 'RSA/MD5',
      2 => 'Diffie-Hellman',
      3 => 'DSA/SHA1',
      5 => 'RSA/SHA1',
      7 => 'DSA/NSEC3/SHA1',
      8 => 'RSA/SHA256',
      10 => 'RSA/SHA512',
      12 => 'ECC-GOST',
      13 => 'ECDSA/SHA256',
      14 => 'ECDSA/SHA384',
      15 => 'Ed25519',
      16 => 'Ed448'
    }.freeze
    
    def self.test_all(servers = nil)
      tester = new
      servers ||= detect_system_dns + COMMON_DNS_SERVERS.values.flatten
      
      {
        system_dns: detect_system_dns,
        tests: servers.uniq.map { |s| { server: s, result: tester.test_server(s) } },
        comparison: tester.compare_servers(servers),
        dnssec_support: tester.check_dnssec,
        leak_test: tester.dns_leak_test,
        cache_test: tester.cache_poisoning_test,
        timestamp: Time.now.to_s
      }
    end
    
    def self.detect_system_dns
      dns_servers = []
      
      case RUBY_PLATFORM
      when /darwin/
        output = `scutil --dns 2>/dev/null`
        dns_servers = output.scan(/nameserver\[.*\] :\s+(\d+\.\d+\.\d+\.\d+)/).flatten.uniq
      when /linux/
        # systemd-resolved
        if File.exist?('/run/systemd/resolve/resolv.conf')
          File.readlines('/run/systemd/resolve/resolv.conf').each do |line|
            dns_servers << $1 if line =~ /nameserver\s+(\d+\.\d+\.\d+\.\d+)/
          end
        elsif File.exist?('/etc/resolv.conf')
          File.readlines('/etc/resolv.conf').each do |line|
            dns_servers << $1 if line =~ /nameserver\s+(\d+\.\d+\.\d+\.\d+)/
          end
        end
      when /win32|mingw/
        output = `powershell -Command "(Get-DnsClientServerAddress -AddressFamily IPv4).ServerAddresses" 2>nul`
        dns_servers = output.scan(/\d+\.\d+\.\d+\.\d+/).uniq
      end
      
      dns_servers.uniq
    end
    
    def test_server(server_ip)
      result = {
        ip: server_ip,
        reachable: false,
        response_time_ms: nil,
        resolution_works: false,
        supports_tcp: false,
        supports_udp: true, # UDP default
        supports_dot: false, # DNS over TLS
        supports_doh: false, # DNS over HTTPS
        edns_support: false,
        dnssec_aware: false,
        errors: []
      }
      
      # Temel UDP test
      begin
        start_time = Time.now
        resolver = Resolv::DNS.new(nameserver: [server_ip], use_tcp: false)
        resolver.timeouts = 5
        
        # A kaydı sorgula
        addresses = resolver.getaddresses('google.com')
        result[:response_time_ms] = ((Time.now - start_time) * 1000).round(2)
        result[:reachable] = true
        result[:resolution_works] = addresses.any?
        
        resolver.close
      rescue => e
        result[:errors] << "UDP query failed: #{e.message}"
      end
      
      # TCP test
      begin
        tcp_resolver = Resolv::DNS.new(nameserver: [server_ip], use_tcp: true)
        tcp_resolver.timeouts = 5
        tcp_resolver.getaddress('cloudflare.com')
        result[:supports_tcp] = true
        tcp_resolver.close
      rescue => e
        result[:errors] << "TCP query failed: #{e.message}"
      end
      
      # EDNS ve büyük sorgu testi
      result[:edns_support] = test_edns(server_ip)
      
      # DNS over TLS (DoT) test - 853 portu
      result[:supports_dot] = test_dot(server_ip)
      
      # DNS over HTTPS (DoH) test - sadece bilinen DoH sunucuları için
      result[:supports_doh] = test_doh(server_ip)
      
      # Çeşitli kayıt tipleri testi
      result[:record_types] = test_record_types(server_ip)
      
      result
    end
    
    def compare_servers(servers)
      results = {}
      
      TEST_DOMAINS.each do |domain|
        domain_results = {}
        
        servers.uniq.each do |server|
          begin
            start = Time.now
            resolver = Resolv::DNS.new(nameserver: [server])
            resolver.timeouts = 3
            
            addresses = resolver.getaddresses(domain)
            time = ((Time.now - start) * 1000).round(2)
            
            domain_results[server] = {
              resolved: addresses.map(&:to_s),
              time_ms: time,
              success: true
            }
            
            resolver.close
          rescue => e
            domain_results[server] = {
              resolved: [],
              time_ms: nil,
              success: false,
              error: e.message
            }
          end
        end
        
        # En hızlı sunucuyu bul
        successful = domain_results.select { |_, v| v[:success] }
        fastest = successful.min_by { |_, v| v[:time_ms] }
        
        results[domain] = {
          servers: domain_results,
          fastest: fastest ? fastest[0] : nil,
          consistency: check_consistency(domain_results)
        }
      end
      
      results
    end
    
    def check_dnssec
      # DNSSEC desteğini kontrol et
      dnssec_tests = {}
      
      # Test domainleri - DNSSEC imzalı
      test_domains = {
        'dnssec-failed.org' => false, # Should fail validation
        'cloudflare.com' => true,     # Should succeed
        'verisign.com' => true        # Should succeed
      }
      
      system_dns = self.class.detect_system_dns.first || '8.8.8.8'
      
      test_domains.each do |domain, should_work|
        result = test_dnssec_domain(domain, system_dns)
        dnssec_tests[domain] = {
          expected: should_work,
          actual: result[:valid],
          details: result
        }
      end
      
      # Algoritma desteği
      dnssec_tests[:algorithms_supported] = check_dnssec_algorithms
      
      # Trust anchor status
      dnssec_tests[:trust_anchors] = check_trust_anchors
      
      dnssec_tests
    end
    
    def dns_leak_test
      # Basit DNS leak testi
      # Gerçek uygulamada dnsleaktest.com API'si veya benzeri kullanılabilir
      
      leak_info = {
        test_method: :internal,
        risks: [],
        dns_servers_detected: self.class.detect_system_dns,
        isp_dns_detected: false,
        vpn_leak_possible: false
      }
      
      # Çok sayıda DNS sunucusu varsa leak şüphesi
      if leak_info[:dns_servers_detected].size > 2
        leak_info[:risks] << "Multiple DNS servers detected - possible misconfiguration"
      end
      
      # Özel IP'ler dışında DNS varsa
      public_dns = leak_info[:dns_servers_detected].reject do |ip|
        IPAddr.new(ip).private? rescue false
      end
      
      if public_dns.any?
        leak_info[:risks] << "Public DNS servers detected: #{public_dns.join(', ')}"
      end
      
      # PTR kaydı kontrolü - ISP leak
      begin
        hostname = Resolv::DNS.new.getname(Socket.ip_address_list.find(&:ipv4_private?).ip_address)
        leak_info[:ptr_record] = hostname.to_s
        leak_info[:isp_dns_detected] = true if hostname.to_s.include?('isp') || hostname.to_s.include?('provider')
      rescue
        leak_info[:ptr_record] = nil
      end
      
      leak_info
    end
    
    def cache_poisoning_test
      # DNS cache poisoning testi
      # Rastgele subdomain sorguları ile cache davranışını test et
      
      test_id = rand(10000..99999)
      subdomain = "test#{test_id}-#{Time.now.to_i}.example.com"
      
      results = {
        test_subdomain: subdomain,
        ttl_consistency: [],
        sequential_queries: []
      }
      
      # Aynı sorguyu birden fazla kez yap
      3.times do |i|
        start = Time.now
        begin
          resolver = Resolv::DNS.new
          resolver.timeouts = 5
          
          # Non-existent domain
          resolver.getaddress(subdomain)
          results[:sequential_queries] << { attempt: i + 1, cached: false, error: 'Should be NXDOMAIN' }
        rescue Resolv::ResolvError
          time = ((Time.now - start) * 1000).round(2)
          results[:sequential_queries] << { 
            attempt: i + 1, 
            cached: i > 0 && time < 10, # Hızlı yanıt cache işareti
            time_ms: time
          }
        end
        
        sleep 0.5
      end
      
      results[:vulnerable] = results[:sequential_queries].any? { |q| q[:cached] && q[:attempt] > 1 }
      results
    end
    
    private
    
    def test_edns(server)
      # EDNS0 desteğini test et - 4096 byte UDP payload
      
      begin
        socket = UDPSocket.new
        socket.connect(server, 53)
        
        # Basit DNS sorgusu + EDNS0 opt
        query = build_dns_query('google.com', 0x0001) # A record
        query_with_edns = add_edns0(query, 4096)
        
        socket.send(query_with_edns, 0)
        response, _ = socket.recvfrom(4096)
        
        # RCODE ve flags kontrolü
        rcode = response[3] & 0x0f
        has_edns = response.size > 512 # EDNS yanıtı genellikle daha büyük
        
        rcode == 0 && has_edns
      rescue
        false
      ensure
        socket&.close
      end
    end
    
    def test_dot(server)
      # DNS over TLS testi - 853 portu
      
      begin
        Timeout.timeout(3) do
          socket = TCPSocket.new(server, 853)
          # TLS handshake başlat
          ssl_context = OpenSSL::SSL::SSLContext.new
          ssl_context.verify_mode = OpenSSL::SSL::VERIFY_PEER
          
          ssl_socket = OpenSSL::SSL::SSLSocket.new(socket, ssl_context)
          ssl_socket.hostname = server
          ssl_socket.connect
          
          # TLS bağlantısı başarılı
          ssl_socket.close
          true
        end
      rescue
        false
      end
    end
    
    def test_doh(server)
      # Bilinen DoH endpoint'lerini kontrol et
      doh_endpoints = {
        '1.1.1.1' => 'https://cloudflare-dns.com/dns-query',
        '8.8.8.8' => 'https://dns.google/dns-query',
        '9.9.9.9' => 'https://dns.quad9.net/dns-query'
      }
      
      return false unless doh_endpoints.key?(server)
      
      begin
        uri = URI(doh_endpoints[server])
        req = Net::HTTP::Get.new(uri)
        req['Accept'] = 'application/dns-json'
        
        res = Net::HTTP.start(uri.hostname, uri.port, use_ssl: true) do |http|
          http.request(req)
        end
        
        res.code == '200'
      rescue
        false
      end
    end
    
    def test_record_types(server)
      types = {}
      
      records_to_test = {
        'A' => Resolv::DNS::Resource::IN::A,
        'AAAA' => Resolv::DNS::Resource::IN::AAAA,
        'MX' => Resolv::DNS::Resource::IN::MX,
        'NS' => Resolv::DNS::Resource::IN::NS,
        'TXT' => Resolv::DNS::Resource::IN::TXT,
        'CNAME' => Resolv::DNS::Resource::IN::CNAME,
        'SOA' => Resolv::DNS::Resource::IN::SOA,
        'PTR' => Resolv::DNS::Resource::IN::PTR
      }
      
      resolver = Resolv::DNS.new(nameserver: [server])
      resolver.timeouts = 3
      
      records_to_test.each do |name, type|
        begin
          case name
          when 'PTR'
            # Reverse lookup
            result = resolver.getname('8.8.8.8')
          else
            result = resolver.getresources('google.com', type)
          end
          
          types[name] = {
            supported: true,
            sample: result.is_a?(Array) ? result.first.to_s : result.to_s
          }
        rescue => e
          types[name] = { supported: false, error: e.message }
        end
      end
      
      resolver.close
      types
    end
    
    def test_dnssec_domain(domain, server)
      result = {
        domain: domain,
        valid: false,
        ad_flag: false,
        errors: []
      }
      
      begin
        # dig +dnssec benzeri sorgu
        resolver = Resolv::DNS.new(nameserver: [server])
        resolver.timeouts = 5
        
        # DNSKEY kaydı sorgula
        dnskeys = resolver.getresources(domain, Resolv::DNS::Resource::IN::DNSKEY)
        result[:has_dnskey] = dnskeys.any?
        
        # RRSIG kaydı var mı?
        # Not: Ruby stdlib RRSIG desteği sınırlı, raw socket gerekir
        
        resolver.close
      rescue => e
        result[:errors] << e.message
      end
      
      result
    end
    
    def check_dnssec_algorithms
      # Sistemde desteklenen algoritmalar
      supported = []
      
      # OpenSSL ile kontrol
      begin
        require 'openssl'
        
        DNSSEC_ALGORITHMS.each do |num, name|
          case num
          when 8 # RSA/SHA256
            supported << name if OpenSSL::Digest.const_defined?(:SHA256)
          when 10 # RSA/SHA512
            supported << name if OpenSSL::Digest.const_defined?(:SHA512)
          when 13 # ECDSA/SHA256
            supported << name if defined?(OpenSSL::PKey::EC)
          when 14 # ECDSA/SHA384
            supported << name if OpenSSL::Digest.const_defined?(:SHA384)
          else
            supported << name # Varsayalım desteklensin
          end
        end
      rescue
        supported = DNSSEC_ALGORITHMS.values
      end
      
      supported
    end
    
    def check_trust_anchors
      anchors = []
      
      # Root zone trust anchor
      root_anchor_file = '/etc/unbound/root.key' # Linux
      if File.exist?(root_anchor_file)
        anchors << { source: :unbound, file: root_anchor_file }
      end
      
      # macOS
      if RUBY_PLATFORM =~ /darwin/
        anchors << { source: :system, status: 'macOS uses system trust store' }
      end
      
      # Windows
      if RUBY_PLATFORM =~ /win32|mingw/
        anchors << { source: :system, status: 'Windows uses system trust store' }
      end
      
      anchors
    end
    
    def build_dns_query(domain, qtype)
      # Basit DNS sorgu paketi oluştur
      id = [rand(65535)].pack('n')
      flags = [0x0100].pack('n') # Standard query, recursion desired
      questions = [1].pack('n')
      answer_rrs = [0].pack('n')
      authority_rrs = [0].pack('n')
      additional_rrs = [0].pack('n')
      
      # QNAME encode
      qname = domain.split('.').map { |part| [part.length].pack('C') + part }.join + "\x00"
      qclass = [0x0001].pack('n') # IN
      
      id + flags + questions + answer_rrs + authority_rrs + additional_rrs + qname + [qtype].pack('n') + qclass
    end
    
    def add_edns0(query, payload_size)
      # EDNS0 OPT kaydı ekle
      # Basit implementasyon - gerçekte daha karmaşık
      
      query[11] = [query[11].ord + 1].pack('C') # ARCOUNT + 1
      
      # OPT pseudo-RR
      opt = "\x00" # Root domain
      opt += [41].pack('n') # OPT type
      opt += [payload_size].pack('n') # UDP payload size
      opt += [0].pack('C') # Extended RCODE
      opt += [0].pack('C') # EDNS version
      opt += [0x8000].pack('n') # DO bit set (DNSSEC OK)
      opt += [0].pack('n') # RDLENGTH
      
      query + opt
    end
    
    def check_consistency(results)
      # Tüm sunucular aynı cevabı veriyor mu?
      all_ips = results.values.map { |v| v[:resolved].sort }
      all_ips.uniq.size == 1
    end
  end
end