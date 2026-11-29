# lib/network_analyzer/dhcp.rb
# DHCP analizi — yalnızca GERÇEK kanıtlar.
# Kaldırılan sahte davranışlar:
#  - sabit özel subnet listesi "DHCP sunucusu" sanıyordu
#  - UDP timeout'u "port açık = DHCP var" olarak yorumlanıyordu
#  - varsayılan gateway, hiç kanıt yokken DHCP sunucusu ilan ediliyordu
#  - Windows'ta yanlış JSON alanından "statik IP" iddiası üretiliyordu
# Yeni sürüm: gerçek lease dosyası + gerçek DHCP Discover broadcast Offer'ları.

require 'socket'
require 'ipaddr'
require 'time'
require 'json'
require 'open3'

module NetworkAnalyzer
  class DHCP
    DHCP_SERVER_PORT = 67
    DHCP_CLIENT_PORT = 68
    DHCP_MAGIC_COOKIE = [0x63, 0x82, 0x53, 0x63].pack('C*')
    PROBE_WINDOW_SEC = 2.0

    DHCP_MESSAGE_TYPES = {
      1 => :discover, 2 => :offer, 3 => :request, 4 => :decline,
      5 => :ack, 6 => :nak, 7 => :release, 8 => :inform
    }.freeze

    def self.analyze(interface)
      analyzer = new(interface)
      enabled = analyzer.dhcp_enabled?
      sanitize({
        status: enabled.nil? ? 'unavailable' : 'completed',
        is_dhcp: enabled,
        server: analyzer.detect_server,
        lease_info: analyzer.lease_info,
        additional_servers: analyzer.detect_additional_servers,
        static_config: analyzer.static_config_check,
        timestamp: Time.now.iso8601,
        note: 'DHCP sunucusu yalnızca gerçek lease kaydı veya gerçek DHCP Offer ile doğrulanır. Gateway varsayımı yapılmaz.'
      })
    end

    def self.safe_text(value, max = 256)
      s = value.to_s.dup
      begin
        s = s.encode(Encoding::UTF_8, invalid: :replace, undef: :replace, replace: '?')
      rescue
        s = s.force_encoding(Encoding::UTF_8).scrub('?')
      end
      s[0, max]
    end

    def self.sanitize(obj)
      case obj
      when Hash
        obj.each_with_object({}) { |(k, v), h| h[sanitize(k)] = sanitize(v) }
      when Array
        obj.map { |v| sanitize(v) }
      when String
        safe_text(obj, 4096)
      else
        obj
      end
    end

    def initialize(interface, probe_window: PROBE_WINDOW_SEC)
      @interface = interface.to_s
      @lease_file = determine_lease_file
      @probe_window = probe_window.to_f.clamp(0.5, 10.0)
      @active_probe = nil
    end

    # Kanıt yoksa false değil nil döner (bilinmiyor).
    def dhcp_enabled?
      if Gem.win_platform?
        out, _err, st = Open3.capture3(
          'powershell', '-NoProfile', '-Command',
          "(Get-NetIPInterface -InterfaceAlias '#{ps_escape(@interface)}' -AddressFamily IPv4).Dhcp"
        )
        return out.to_s.strip.downcase == 'enabled' if st.success? && !out.to_s.strip.empty?
      elsif RUBY_PLATFORM =~ /darwin/
        out, _err, st = Open3.capture3('ipconfig', 'getpacket', @interface)
        return !out.to_s.strip.empty? if st.success? && !out.to_s.strip.empty?
      elsif RUBY_PLATFORM =~ /linux/
        out, _err, st = Open3.capture3('nmcli', '-t', '-f', 'GENERAL.DHCP', 'device', 'show', @interface)
        return out.to_s.strip.downcase == 'enabled' if st.success? && !out.to_s.strip.empty?
      end

      return nil unless @lease_file && File.exist?(@lease_file)
      content = File.binread(@lease_file) rescue ''
      content.include?('lease') ? true : nil
    rescue
      nil
    end

    def detect_server
      info = { ip: nil, response_time: nil, reliability: nil, evidence: [] }

      if @lease_file && File.exist?(@lease_file)
        ip = extract_from_lease_file('dhcp-server-identifier')
        if ip
          info[:ip] = ip
          info[:evidence] << { source: 'lease_file', ip: ip, file: @lease_file }
          info[:lease_duration] = extract_lease_duration
        end
      end

      probe = active_dhcp_probe
      if probe[:offer_received]
        info[:ip] ||= probe[:ip]
        info[:response_time] = probe[:response_time]
        info[:offers] = probe[:offers]
        info[:evidence] << {
          source: 'dhcp_discover_broadcast',
          offer_count: probe[:offers].length,
          responding_ips: probe[:offers].map { |o| o[:ip] }
        }
      elsif probe[:error]
        info[:probe_error] = probe[:error]
      end

      gw = gateway_candidate
      info[:gateway_candidate] = gw if gw
      info[:verified] = !info[:ip].nil?
      info[:note] = 'Gateway yalnızca adaydır; Offer/lease kanıtı olmadan DHCP sunucusu ilan edilmez.'
      info
    end

    def lease_info
      return { status: 'unavailable', reason: 'lease_file_not_found', all_leases: [], active_lease: nil } unless @lease_file && File.exist?(@lease_file)

      leases = []
      current = {}
      File.readlines(@lease_file).each do |line|
        case line
        when /lease\s+(\d+\.\d+\.\d+\.\d+)/
          current = { ip: $1, starts: nil, ends: nil, server: nil }
        when /starts\s+\d+\s+(.+);/
          current[:starts] = parse_time($1)
        when /ends\s+\d+\s+(.+);/
          current[:ends] = parse_time($1)
        when /dhcp-server-identifier\s+(\d+\.\d+\.\d+\.\d+)/
          current[:server] = $1
        when /renew\s+\d+\s+(.+);/
          current[:renew] = parse_time($1)
        when /rebind\s+\d+\s+(.+);/
          current[:rebind] = parse_time($1)
        when /^}/
          leases << current if current[:ip]
        end
      end

      active = leases.find { |l| l[:ends] && l[:ends] > Time.now }
      {
        status: 'completed',
        all_leases: leases,
        active_lease: active,
        remaining_time: active ? (active[:ends] - Time.now).to_i : 0,
        total_leases: leases.size
      }
    rescue => e
      { status: 'error', reason: e.class.to_s, error: self.class.safe_text(e.message, 200), all_leases: [] }
    end

    # Eski "rogue servers" iddiası kaldırıldı: yetki listemiz yoksa
    # "unauthorized" diyemeyiz. Yalnızca ek yanıtlayıcıları raporlarız.
    def detect_additional_servers
      servers = []
      known = detect_server[:ip]

      if @lease_file && File.exist?(@lease_file)
        ids = File.binread(@lease_file).to_s.scan(/dhcp-server-identifier\s+(\d+\.\d+\.\d+\.\d+)/).flatten.uniq
        (ids - [known].compact).each do |ip|
          servers << {
            ip: ip, detected_in: 'lease_file', risk_level: 'info',
            reason: 'Lease dosyasında birden fazla DHCP sunucu kimliği görüldü; yetki operatör tarafından doğrulanmalı.'
          }
        end
      end

      offer_ips = active_dhcp_probe[:offers].map { |o| o[:ip] }.uniq
      (offer_ips - [known].compact).each do |ip|
        servers << {
          ip: ip, detected_in: 'dhcp_discover_offer', risk_level: 'info',
          reason: 'Broadcast Discover sırasında birden fazla DHCP Offer alındı; yetki doğrulanmadı.'
        }
      end

      {
        detected: servers.any?,
        additional_responders: servers,
        servers: servers,
        recommendation: servers.empty? ? 'Ek DHCP yanıtlayıcı gözlemlenmedi.' : 'Ek DHCP yanıtlayıcılar gözlemlendi; yetki durumunu operatör doğrulamalı.',
        note: 'Bu modül unauthorized/rogue kararı vermez; yalnızca gerçek gözlemleri raporlar.'
      }
    end

    def static_config_check
      case RUBY_PLATFORM
      when /linux/  then check_linux_static
      when /darwin/ then check_macos_static
      when /win32|mingw/ then check_windows_static
      else { method: :unknown, is_static: nil, details: 'Platform belirlenemedi' }
      end
    end

    private

    def ps_escape(s)
      s.gsub("'", "''")
    end

    def determine_lease_file
      paths = [
        "/var/lib/dhcp/dhclient.#{@interface}.leases",
        "/var/lib/dhclient/dhclient.#{@interface}.leases",
        "/var/lib/dhcpcd/dhcpcd-#{@interface}.lease",
        "/var/db/dhclient.leases.#{@interface}",
        "/var/lib/NetworkManager/dhclient-#{@interface}.lease"
      ]
      paths.find { |p| File.exist?(p) }
    end

    def extract_from_lease_file(key)
      return nil unless @lease_file && File.exist?(@lease_file)
      File.read(@lease_file)[/#{Regexp.escape(key)}\s+(.+?);/, 1]&.strip
    end

    def extract_lease_duration
      return nil unless @lease_file && File.exist?(@lease_file)
      File.read(@lease_file)[/option\s+dhcp-lease-time\s+(\d+)/, 1]&.to_i
    end

    def parse_time(str)
      Time.parse(str.to_s.gsub('/', '-'))
    rescue
      nil
    end

    # Gateway ADayıdır; DHCP sunucusu değildir.
    def gateway_candidate
      if Gem.win_platform?
        out, _err, st = Open3.capture3('powershell', '-NoProfile', '-Command',
                                 '(Get-NetRoute -DestinationPrefix "0.0.0.0/0" | Select-Object -First 1).NextHop')
        return out.to_s.strip if st.success? && out.to_s.strip.match?(/\A\d+\.\d+\.\d+\.\d+\z/)
      elsif RUBY_PLATFORM =~ /darwin/
        out, _err, st = Open3.capture3('route', '-n', 'get', 'default')
        ip = out.to_s[/gateway:\s*(\d+\.\d+\.\d+\.\d+)/, 1]
        return ip if st.success? && ip
      elsif RUBY_PLATFORM =~ /linux/
        out, _err, st = Open3.capture3('ip', 'route', 'show', 'default')
        ip = out.to_s[/default via (\d+\.\d+\.\d+\.\d+)/, 1]
        return ip if st.success? && ip
      end
      nil
    rescue
      nil
    end

    # Gerçek DHCP Discover broadcast; tüm Offer'ları toplar.
    def active_dhcp_probe
      return @active_probe if @active_probe
      if ENV['PASSIVE_MODE']
        return @active_probe = {
          ip: nil, response_time: nil, offer_received: false, offers: [],
          error: 'passive_mode_active_probe_skipped'
        }
      end
      result = { ip: nil, response_time: nil, offer_received: false, offers: [] }
      socket = nil
      begin
        socket = UDPSocket.new
        socket.setsockopt(Socket::SOL_SOCKET, Socket::SO_BROADCAST, 1)
        socket.setsockopt(Socket::SOL_SOCKET, Socket::SO_REUSEADDR, 1)
        socket.bind('0.0.0.0', DHCP_CLIENT_PORT)

        started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        socket.send(build_discover_packet, 0, '255.255.255.255', DHCP_SERVER_PORT)

        seen = {}
        loop do
          now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
          remaining = @probe_window - (now - started)
          break if remaining <= 0
          ready = IO.select([socket], nil, nil, remaining)
          break unless ready
          data, addr = socket.recvfrom(2048)
          next unless valid_dhcp_offer?(data)
          ip = addr[3].to_s
          next if ip.empty? || seen[ip]
          seen[ip] = true
          result[:offers] << {
            ip: ip,
            response_time: ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - started) * 1000).round(2),
            offered_ip: extract_offered_ip(data)
          }
        end

        first = result[:offers].first
        if first
          result[:ip] = first[:ip]
          result[:response_time] = first[:response_time]
          result[:offered_ip] = first[:offered_ip]
          result[:offer_received] = true
        else
          result[:error] = 'no_dhcp_offer_in_probe_window'
        end
      rescue Errno::EACCES, Errno::EPERM
        result[:error] = 'raw_udp_bind_privilege_required'
      rescue => e
        result[:error] = "#{e.class}: #{self.class.safe_text(e.message, 160)}"
      ensure
        socket&.close
      end
      @active_probe = result
    end

    def build_discover_packet
      packet = ''
      packet << [0x01].pack('C')                    # Boot Request
      packet << [0x01].pack('C')                    # Ethernet
      packet << [0x06].pack('C')                    # MAC length
      packet << [0x00].pack('C')                    # Hops
      packet << [rand(2**32)].pack('N')             # Transaction ID
      packet << [0x0000].pack('n')                  # Seconds
      packet << [0x8000].pack('n')                  # Broadcast flag
      packet << [0].pack('N') * 4                   # IP / Your / Server / Gateway
      packet << random_mac
      packet << "\x00" * 10
      packet << "\x00" * 64
      packet << "\x00" * 128
      packet << DHCP_MAGIC_COOKIE
      packet << [0x35, 0x01, 0x01].pack('C*')       # Option 53: Discover
      packet << [0x3d, 0x07, 0x01].pack('C*') + random_mac
      packet << [0x37, 0x04, 0x01, 0x03, 0x06, 0x0f].pack('C*')
      packet << [0xff].pack('C')
      packet
    end

    def random_mac
      (1..6).map { rand(256).chr }.join
    end

    def valid_dhcp_offer?(data)
      return false if data.to_s.length < 240
      data[236, 4] == DHCP_MAGIC_COOKIE &&
        data.include?([0x35, 0x01, 0x02].pack('C*'))
    end

    def extract_offered_ip(data)
      data[16, 4].unpack('C4').join('.')
    end

    def check_linux_static
      out, _err, st = Open3.capture3('nmcli', '-t', '-f', 'GENERAL.DHCP', 'device', 'show', @interface)
      if st.success? && !out.to_s.strip.empty?
        value = out.to_s.strip.downcase
        return { method: :nmcli, is_static: value == 'disabled', is_dhcp: value == 'enabled',
                 details: "nmcli DHCP=#{value}" }
      end
      lease = @lease_file && File.exist?(@lease_file)
      { method: :lease_file, is_static: lease ? false : nil, is_dhcp: lease ? true : nil,
        details: lease ? 'DHCP lease dosyası bulundu' : 'Kanıt yok; statik/DHCP bilinmiyor' }
    end

    def check_macos_static
      out, _err, st = Open3.capture3('ipconfig', 'getpacket', @interface)
      has_lease = st.success? && !out.to_s.strip.empty?
      { method: :ipconfig, is_static: has_lease ? false : nil, is_dhcp: has_lease ? true : nil,
        details: has_lease ? 'DHCP lease active' : 'Kanıt yok' }
    end

    def check_windows_static
      out, _err, st = Open3.capture3(
        'powershell', '-NoProfile', '-Command',
        "(Get-NetIPInterface -InterfaceAlias '#{ps_escape(@interface)}' -AddressFamily IPv4).Dhcp"
      )
      value = out.to_s.strip.downcase
      if st.success? && %w[enabled disabled].include?(value)
        { method: 'Get-NetIPInterface.Dhcp', is_static: value == 'disabled', is_dhcp: value == 'enabled',
          details: "DHCP=#{value}" }
      else
        { method: 'Get-NetIPInterface.Dhcp', is_static: nil, is_dhcp: nil, details: 'Kanıt yok; statik/DHCP bilinmiyor' }
      end
    end
  end
end
