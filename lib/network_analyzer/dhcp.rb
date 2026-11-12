# lib/network_analyzer/dhcp.rb
require 'socket'
require 'ipaddr'

module NetworkAnalyzer
  class DHCP
    DHCP_SERVER_PORT = 67
    DHCP_CLIENT_PORT = 68
    DHCP_MAGIC_COOKIE = [0x63, 0x82, 0x53, 0x63].pack('C*')
    
    DHCP_MESSAGE_TYPES = {
      1 => :discover,
      2 => :offer,
      3 => :request,
      4 => :decline,
      5 => :ack,
      6 => :nak,
      7 => :release,
      8 => :inform
    }.freeze
    
    def self.analyze(interface)
      analyzer = new(interface)
      {
        is_dhcp: analyzer.dhcp_enabled?,
        server: analyzer.detect_server,
        lease_info: analyzer.lease_info,
        rogue_servers: analyzer.detect_rogue_servers,
        static_config: analyzer.static_config_check,
        timestamp: Time.now.to_s
      }
    end
    
    def initialize(interface)
      @interface = interface
      @lease_file = determine_lease_file
    end
    
    def dhcp_enabled?
      # Lease dosyası var mı ve geçerli mi?
      return false unless @lease_file && File.exist?(@lease_file)
      
      content = File.read(@lease_file)
      content.include?('lease') && content.include?('interface')
    end
    
    def detect_server
      # Mevcut DHCP sunucusunu tespit et
      server_info = {
        ip: nil,
        response_time: nil,
        reliability: nil
      }
      
      # Yöntem 1: Lease dosyasından
      if @lease_file && File.exist?(@lease_file)
        server_info[:ip] = extract_from_lease_file('dhcp-server-identifier')
        server_info[:lease_duration] = extract_lease_duration
      end
      
      # Yöntem 2: DHCP Discover gönder (passive mode'da değilsek)
      unless ENV['PASSIVE_MODE']
        begin
          server_info.merge!(active_dhcp_probe)
        rescue => e
          server_info[:probe_error] = e.message
        end
      end
      
      # Yöntem 3: Routing table'dan
      server_info[:ip] ||= gateway_as_dhcp
      
      server_info
    end
    
    def lease_info
      return nil unless @lease_file && File.exist?(@lease_file)
      
      leases = []
      current_lease = {}
      
      File.readlines(@lease_file).each do |line|
        case line
        when /lease\s+(\d+\.\d+\.\d+\.\d+)/
          current_lease = { ip: $1, starts: nil, ends: nil, server: nil }
        when /starts\s+\d+\s+(.+);/
          current_lease[:starts] = parse_time($1)
        when /ends\s+\d+\s+(.+);/
          current_lease[:ends] = parse_time($1)
        when /dhcp-server-identifier\s+(\d+\.\d+\.\d+\.\d+)/
          current_lease[:server] = $1
        when /renew\s+\d+\s+(.+);/
          current_lease[:renew] = parse_time($1)
        when /rebind\s+\d+\s+(.+);/
          current_lease[:rebind] = parse_time($1)
        when /^}/
          leases << current_lease if current_lease[:ip]
        end
      end
      
      # Aktif lease'i bul
      active = leases.find { |l| l[:ends] && l[:ends] > Time.now }
      
      {
        all_leases: leases,
        active_lease: active,
        remaining_time: active ? (active[:ends] - Time.now).to_i : 0,
        total_leases: leases.size
      }
    end
    
    def detect_rogue_servers
      # Birden fazla DHCP sunucusu var mı?
      rogue_list = []
      
      # Yöntem 1: Lease dosyasındaki farklı sunucular
      if @lease_file && File.exist?(@lease_file)
        content = File.read(@lease_file)
        servers = content.scan(/dhcp-server-identifier\s+(\d+\.\d+\.\d+\.\d+)/).flatten.uniq
        
        if servers.size > 1
          rogue_list = servers[1..-1].map do |ip|
            {
              ip: ip,
              detected_in: 'lease_file',
              risk_level: :high,
              reason: 'Multiple DHCP servers detected'
            }
          end
        end
      end
      
      # Yöntem 2: Network üzerinde tarama (opsiyonel)
      unless ENV['PASSIVE_MODE']
        discovered = network_dhcp_scan
        known_server = detect_server[:ip]
        
        discovered.each do |srv|
          next if srv[:ip] == known_server
          
          rogue_list << {
            ip: srv[:ip],
            detected_in: 'active_scan',
            response_time: srv[:response_time],
            risk_level: :critical,
            reason: 'Unauthorized DHCP server responding'
          }
        end
      end
      
      {
        detected: rogue_list.any?,
        servers: rogue_list,
        recommendation: rogue_list.any? ? 'Investigate unauthorized DHCP servers immediately' : 'No rogue servers detected'
      }
    end
    
    def static_config_check
      # IP statik mi DHCP mi?
      case RUBY_PLATFORM
      when /linux/
        check_linux_static
      when /darwin/
        check_macos_static
      when /win32|mingw/
        check_windows_static
      else
        { method: :unknown, is_static: nil }
      end
    end
    
    private
    
    def determine_lease_file
      paths = [
        "/var/lib/dhcp/dhclient.#{@interface}.leases",
        "/var/lib/dhclient/dhclient.#{@interface}.leases",
        "/var/lib/dhcpcd/dhcpcd-#{@interface}.lease",
        "/var/db/dhclient.leases.#{@interface}", # macOS
        "/var/lib/NetworkManager/dhclient-#{@interface}.lease"
      ]
      
      paths.find { |p| File.exist?(p) }
    end
    
    def extract_from_lease_file(key)
      return nil unless @lease_file && File.exist?(@lease_file)
      
      File.read(@lease_file)[/#{key}\s+(.+?);/, 1]&.strip
    end
    
    def extract_lease_duration
      return nil unless @lease_file
      
      content = File.read(@lease_file)
      if content =~ /option\s+dhcp-lease-time\s+(\d+)/
        $1.to_i
      end
    end
    
    def parse_time(time_str)
      # DHCP lease zaman formatı: 2024/01/15 10:30:45
      Time.parse(time_str.gsub('/', '-')) rescue nil
    end
    
    def gateway_as_dhcp
      case RUBY_PLATFORM
      when /linux/
        `ip route | grep default | awk '{print $3}'`.strip
      when /darwin/
        `netstat -rn | grep default | head -1 | awk '{print $2}'`.strip
      end
    end
    
    def active_dhcp_probe
      # DHCP Discover paketi oluştur ve gönder
      # NOT: Bu işlem root yetkisi gerektirir
      
      result = { ip: nil, response_time: nil, offer_received: false }
      
      begin
        # Raw socket aç
        socket = UDPSocket.new
        socket.setsockopt(Socket::SOL_SOCKET, Socket::SO_BROADCAST, 1)
        socket.setsockopt(Socket::SOL_SOCKET, Socket::SO_REUSEADDR, 1)
        
        # Bind to client port
        socket.bind('0.0.0.0', DHCP_CLIENT_PORT)
        
        # DHCP Discover paketi oluştur
        discover_packet = build_discover_packet
        
        start_time = Time.now
        
        # Broadcast gönder
        socket.send(discover_packet, 0, '255.255.255.255', DHCP_SERVER_PORT)
        
        # Timeout ile yanıt bekle
        Timeout.timeout(5) do
          loop do
            data, addr = socket.recvfrom(1024)
            if valid_dhcp_offer?(data)
              result[:ip] = addr[3]
              result[:response_time] = ((Time.now - start_time) * 1000).round(2)
              result[:offer_received] = true
              result[:offered_ip] = extract_offered_ip(data)
              break
            end
          end
        end
        
      rescue Timeout::Error
        result[:error] = 'No DHCP response within timeout'
      rescue Errno::EACCES, Errno::EPERM
        result[:error] = 'Root privileges required for active DHCP probe'
      rescue => e
        result[:error] = e.message
      ensure
        socket&.close
      end
      
      result
    end
    
    def build_discover_packet
      # Basitleştirilmiş DHCP Discover paketi
      # Gerçek implementasyonda dhcp-ruby gem'i kullanılabilir
      
      packet = ''
      packet << [0x01].pack('C')                    # Message type: Boot Request
      packet << [0x01].pack('C')                    # Hardware type: Ethernet
      packet << [0x06].pack('C')                    # Hardware address length: 6
      packet << [0x00].pack('C')                    # Hops
      packet << [rand(2**32)].pack('N')             # Transaction ID
      packet << [0x0000].pack('n')                  # Seconds elapsed
      packet << [0x8000].pack('n')                  # Bootp flags: Broadcast
      packet << [0x00000000].pack('N')              # Client IP
      packet << [0x00000000].pack('N')              # Your IP
      packet << [0x00000000].pack('N')              # Server IP
      packet << [0x00000000].pack('N')              # Gateway IP
      packet << random_mac                          # Client hardware address
      packet << "\x00" * 10                         # Padding
      packet << "\x00" * 64                         # Server host name
      packet << "\x00" * 128                        # Boot file name
      packet << DHCP_MAGIC_COOKIE                   # Magic cookie
      
      # DHCP Options
      packet << [0x35, 0x01, 0x01].pack('C*')       # Option 53: DHCP Discover
      packet << [0x3d, 0x07, 0x01].pack('C*') + random_mac # Option 61: Client identifier
      packet << [0x37, 0x04, 0x01, 0x03, 0x06, 0x0f].pack('C*') # Option 55: Parameter request list
      packet << [0xff].pack('C')                    # End option
      
      packet
    end
    
    def random_mac
      # Rastgele MAC adresi (gerçek MAC kullanılmalı production'da)
      (1..6).map { rand(256).chr }.join
    end
    
    def valid_dhcp_offer?(data)
      return false if data.length < 240
      
      # Magic cookie kontrolü
      data[236, 4] == DHCP_MAGIC_COOKIE &&
        data.include?([0x35, 0x01, 0x02].pack('C*')) # DHCP Offer
    end
    
    def extract_offered_ip(data)
      # 'Your IP' alanından offered IP'yi çıkar
      data[16, 4].unpack('C4').join('.')
    end
    
    def network_dhcp_scan
      # Network üzerinde DHCP sunucusu tara
      # NOT: Sadece yetkili ortamlarda kullanılmalı
      
      servers = []
      
      # Ping sweep öncesi DHCP portlarını tara
      common_subnets = generate_common_subnets
      
      common_subnets.each do |subnet|
        next unless reachable?(subnet)
        
        begin
          socket = UDPSocket.new
          socket.bind('0.0.0.0', 0)
          socket.connect(subnet, DHCP_SERVER_PORT)
          
          # Hızlı probe
          socket.send("\x00", 0)
          
          # ICMP port unreachable bekleme
          Timeout.timeout(0.5) { socket.recv(1) }
        rescue Timeout::Error
          # Port açık olabilir
          servers << { ip: subnet, method: :tcp_probe }
        rescue Errno::ECONNREFUSED
          # Port kapalı
        rescue => e
          # Diğer hatalar
        ensure
          socket&.close
        end
      end
      
      servers
    end
    
    def generate_common_subnets
      # Yaygın DHCP sunucu IP'leri
      bases = ['192.168.1', '192.168.0', '10.0.0', '172.16.0']
      bases.flat_map { |b| (1..10).map { |i| "#{b}.#{i}" } }
    end
    
    def reachable?(ip)
      # Hızlı ping kontrolü
      system("ping -c 1 -W 1 #{ip} > /dev/null 2>&1")
    end
    
    def check_linux_static
      # NetworkManager kullanıyor mu?
      nm_active = system("nmcli device show #{@interface} > /dev/null 2>&1")
      
      if nm_active
        output = `nmcli device show #{@interface}`
        method = output[/IP4\.ADDRESS\[1\].+/] ? :nm_static : :nm_dhcp
        is_static = output.include?('IP4.ADDRESS') && !output.include?('DHCP4')
      else
        # /etc/network/interfaces veya systemd-networkd
        output = `ip addr show #{@interface}`
        is_static = !File.exist?("/var/run/dhclient.#{@interface}.pid")
        method = :legacy
      end
      
      {
        method: method,
        is_static: is_static,
        details: is_static ? 'Static IP configuration detected' : 'DHCP configuration detected'
      }
    end
    
    def check_macos_static
      output = `ipconfig getpacket #{@interface} 2>/dev/null`
      
      is_dhcp = output && !output.empty?
      
      {
        method: :ipconfig,
        is_static: !is_dhcp,
        details: is_dhcp ? 'DHCP lease active' : 'Static configuration or no lease'
      }
    end
    
    def check_windows_static
      output = `powershell -Command "Get-NetIPConfiguration -InterfaceAlias '#{@interface}' | Select-Object NetIPv4Interface | ConvertTo-Json" 2>nul`
      
      begin
        data = JSON.parse(output)
        is_dhcp = data['Dhcp'] == true
      rescue
        is_dhcp = nil
      end
      
      {
        method: :powershell,
        is_static: !is_dhcp,
        details: is_dhcp.nil? ? 'Unknown' : (is_dhcp ? 'DHCP enabled' : 'Static IP')
      }
    end
  end
end