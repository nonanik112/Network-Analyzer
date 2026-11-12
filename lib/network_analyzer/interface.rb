# lib/network_analyzer/interface.rb
require 'socket'
require 'ipaddr'

module NetworkAnalyzer
  class Interface
    def self.default
      case RUBY_PLATFORM
      when /darwin/
        `route get default 2>/dev/null | grep interface | awk '{print $2}'`.strip.then { |s| s.empty? ? 'en0' : s }
      when /linux/
        `ip route 2>/dev/null | grep default | awk '{print $5}' | head -1`.strip.then { |s| s.empty? ? 'eth0' : s }
      when /win32|mingw/
        `powershell -Command "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1).InterfaceAlias" 2>nul`.strip
      else
        'eth0'
      end
    end

    def self.scan(iface = nil)
      iface ||= default

      info = {
        name:       iface,
        addresses:  [],
        mac:        nil,
        mtu:        1500,
        status:     :unknown,
        gateway:    nil,
        subnet:     nil,
        network:    nil,
        ipv4:       nil,
        ipv6:       nil,
        encryption: nil
      }

      begin
        case RUBY_PLATFORM
        when /darwin/ then scan_macos(iface, info)
        when /linux/  then scan_linux(iface, info)
        when /win32|mingw/ then scan_windows(iface, info)
        end
      rescue => e
        info[:error] = e.message
      end

      # Fallback: Ruby Socket API ile primary IP
      if info[:ipv4].nil?
        begin
          ip = UDPSocket.open { |s| s.connect('8.8.8.8', 80); s.addr.last }
          info[:ipv4] = ip
          info[:addresses] << { ip: ip, version: :ipv4, prefix: 24 } if info[:addresses].empty?
        rescue; end
      end

      # Subnet hesapla
      if info[:ipv4] && info[:subnet].nil?
        prefix = info[:addresses].find { |a| a[:version] == :ipv4 }&.dig(:prefix) || 24
        begin
          net = IPAddr.new("#{info[:ipv4]}/#{prefix}").mask(prefix)
          info[:subnet]  = "#{net}/#{prefix}"
          info[:network] = info[:subnet]
        rescue; end
      end

      info
    end

    def self.scan_macos(iface, info)
      output = `ifconfig #{iface} 2>/dev/null`

      info[:mac] = output[/ether\s+([0-9a-f:]{17})/i, 1]
      info[:mtu] = output[/mtu\s+(\d+)/, 1]&.to_i || 1500
      info[:status] = output.include?('status: active') ? :up : :down

      output.scan(/inet\s+(\d+\.\d+\.\d+\.\d+)/).each do |m|
        next if m[0] == '127.0.0.1'
        prefix = output[/#{Regexp.escape(m[0])}\s.*?netmask\s+(0x[0-9a-f]+)/i, 1]
        prefix = prefix ? (prefix.to_i(16).to_s(2).count('1')) : 24
        info[:addresses] << { ip: m[0], version: :ipv4, prefix: prefix }
        info[:ipv4] ||= m[0]
      end

      output.scan(/inet6\s+([0-9a-f:]+)/i).each do |m|
        next if m[0].start_with?('fe80', '::1')
        info[:addresses] << { ip: m[0], version: :ipv6 }
        info[:ipv6] ||= m[0]
      end

      info[:gateway] = `route -n get default 2>/dev/null | grep gateway | awk '{print $2}'`.strip
      info[:gateway] = nil if info[:gateway].empty?

      # WiFi encryption
      wifi = `networksetup -getairportnetwork #{iface} 2>/dev/null`
      unless wifi.include?('not associated')
        security = `system_profiler SPAirPortDataType 2>/dev/null | grep -A2 'Current Network' | grep 'Security'`
        info[:encryption] = security[/:\s+(.+)/, 1]&.strip
      end
    end

    def self.scan_linux(iface, info)
      output = `ip addr show #{iface} 2>/dev/null`

      info[:mac]    = output[/link\/ether\s+([0-9a-f:]{17})/i, 1]
      info[:status] = output.include?('state UP') ? :up : :down

      output.scan(/inet\s+(\d+\.\d+\.\d+\.\d+)\/(\d+)/).each do |ip, prefix|
        next if ip == '127.0.0.1'
        info[:addresses] << { ip: ip, version: :ipv4, prefix: prefix.to_i }
        info[:ipv4] ||= ip
      end

      output.scan(/inet6\s+([0-9a-f:]+)\/(\d+)/i).each do |ip, prefix|
        next if ip.start_with?('fe80', '::1')
        info[:addresses] << { ip: ip, version: :ipv6, prefix: prefix.to_i }
        info[:ipv6] ||= ip
      end

      mtu_out = `ip link show #{iface} 2>/dev/null`
      info[:mtu] = mtu_out[/mtu\s+(\d+)/, 1]&.to_i || 1500

      info[:gateway] = `ip route 2>/dev/null | grep default | awk '{print $3}' | head -1`.strip
      info[:gateway] = nil if info[:gateway].empty?

      # WiFi encryption (iw veya iwconfig)
      wifi = `iw dev #{iface} link 2>/dev/null`
      unless wifi.include?('Not connected')
        info[:encryption] = wifi[/DTIMs per beacon:\s*.*\n.*\n.*\n.*\n.*cipher:\s*(.+)/i, 1]&.strip ||
                            (`iwconfig #{iface} 2>/dev/null`[/Encryption key:(.+)/i, 1]&.strip)
      end
    end

    def self.scan_windows(iface, info)
      ps = ->(cmd) { `powershell -Command "#{cmd}" 2>nul`.strip }

      adapter = ps.call("Get-NetAdapter -Name '#{iface}' | Select-Object MacAddress,Status,MtuSize | ConvertTo-Json")
      begin
        data = JSON.parse(adapter)
        info[:mac]    = data['MacAddress']&.gsub('-', ':')
        info[:mtu]    = data['MtuSize'] || 1500
        info[:status] = data['Status'] == 'Up' ? :up : :down
      rescue; end

      ip_data = ps.call("Get-NetIPAddress -InterfaceAlias '#{iface}' -AddressFamily IPv4 | Select-Object IPAddress,PrefixLength | ConvertTo-Json")
      begin
        Array(JSON.parse(ip_data)).each do |a|
          next if a['IPAddress']&.start_with?('127.')
          info[:addresses] << { ip: a['IPAddress'], version: :ipv4, prefix: a['PrefixLength'] }
          info[:ipv4] ||= a['IPAddress']
        end
      rescue; end

      gw = ps.call("(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceAlias '#{iface}' | Select-Object -First 1).NextHop")
      info[:gateway] = gw.empty? ? nil : gw
    end
  end
end