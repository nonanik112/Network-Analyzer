# lib/network_analyzer/device_scanner.rb
require 'ipaddr'
require 'socket'
require 'open3'

module NetworkAnalyzer
  class DeviceScanner
    OUI_URL = 'https://standards-oui.ieee.org/oui/oui.txt'.freeze
    COMMON_VENDORS = {
      # VMware
      '00:50:56' => 'VMware',
      '00:0C:29' => 'VMware',
      # VirtualBox / QEMU
      '08:00:27' => 'VirtualBox',
      '52:54:00' => 'QEMU/KVM',
      # Parallels
      '00:1C:42' => 'Parallels',
      # Raspberry Pi
      'B8:27:EB' => 'Raspberry Pi',
      'DC:A6:32' => 'Raspberry Pi',
      # NVIDIA
      '00:04:4B' => 'NVIDIA',
      # Google
      '3C:5A:B4' => 'Google',
      # Apple
      'F0:18:98' => 'Apple',
      'AC:DE:48' => 'Apple',
      '64:9A:BE' => 'Apple',
      # Intel
      '00:1B:21' => 'Intel',
      '00:1C:C4' => 'Intel',
      'A4:02:B9' => 'Intel',
      # Cisco
      '00:26:BB' => 'Cisco',
      '00:1A:1E' => 'Cisco',
      # Microsoft
      '00:03:FF' => 'Microsoft',
      '50:1A:C5' => 'Microsoft',
      '28:18:78' => 'Microsoft',
      # Amazon
      'FC:EC:DA' => 'Amazon',
      'F0:27:65' => 'Amazon',
      # Xiaomi
      'A4:45:19' => 'Xiaomi',
      '64:69:4E' => 'Xiaomi',
      '00:9E:C8' => 'Xiaomi',
      # Huawei
      '18:93:7F' => 'Huawei',
      '00:E0:FC' => 'Huawei',
      '24:DB:AC' => 'Huawei',
      # Dell
      '00:08:22' => 'Dell',
      '00:0B:DB' => 'Dell',
      'F8:BC:12' => 'Dell',
      '00:21:9B' => 'Dell',
      '00:14:22' => 'Dell',
      # Brother
      '3C:2A:F4' => 'Brother',
      # Hewlett-Packard
      '00:80:77' => 'Hewlett-Packard',
      '9C:8E:99' => 'Hewlett-Packard',
      'B4:99:BA' => 'Hewlett-Packard'
    }.freeze
    
    def self.scan(subnet = nil)
      scanner = new(subnet)
      scanner.discover_devices
    end
    
    def initialize(subnet = nil)
      @subnet = subnet || detect_local_subnet
      @oui_table = load_oui_table
      @local_mac = get_local_mac
      @local_ip = get_local_ip
    end
    
    def discover_devices
      results = {
        subnet: @subnet,
        scan_time: Time.now,
        local_device: {
          ip: @local_ip,
          mac: @local_mac,
          vendor: lookup_vendor(@local_mac)
        },
        devices: [],
        stats: {
          total_found: 0,
          by_vendor: {},
          by_connection_type: { wired: 0, wireless: 0, unknown: 0 }
        }
      }
      
      puts "🔍 Scanning subnet #{@subnet} for devices...".colorize(:cyan)
      
      # ARP tablosundan mevcut kayıtlar
      arp_devices = scan_arp_table
      results[:devices].concat(arp_devices)
      
      # Aktif ARP taraması
      if Process.uid == 0 || RUBY_PLATFORM =~ /win32|mingw/
        active_devices = active_arp_scan
        # Merge unique devices
        active_devices.each do |device|
          unless results[:devices].any? { |d| d[:mac] == device[:mac] }
            results[:devices] << device
          end
        end
      else
        results[:note] = 'Run as root for active ARP scanning'
      end
      
      # Ping sweep
      ping_devices = ping_sweep
      ping_devices.each do |ip|
        unless results[:devices].any? { |d| d[:ip] == ip }
          results[:devices] << {
            ip: ip,
            mac: nil,
            vendor: :unknown,
            method: :ping,
            hostname: resolve_hostname(ip)
          }
        end
      end
      
      # Cihaz analizi
      results[:devices].each { |d| analyze_device(d) }
      
      # İstatistikler
      results[:stats][:total_found] = results[:devices].size
      results[:stats][:by_vendor] = results[:devices].group_by { |d| d[:vendor] }.transform_values(&:count)
      
      # Gateway tespiti
      results[:gateway] = identify_gateway(results[:devices])
      
      display_device_table(results[:devices])
      results
    end
    
    def scan_arp_table
      devices = []
      
      arp_entries = case RUBY_PLATFORM
                    when /darwin/
                      parse_macos_arp
                    when /linux/
                      parse_linux_arp
                    when /win32|mingw/
                      parse_windows_arp
                    else
                      []
                    end
      
      arp_entries.each do |entry|
        next if entry[:mac] == 'ff:ff:ff:ff:ff:ff' # Broadcast
        next if entry[:mac] == '00:00:00:00:00:00' # Invalid
        
        devices << {
          ip: entry[:ip],
          mac: entry[:mac],
          vendor: lookup_vendor(entry[:mac]),
          interface: entry[:interface],
          method: :arp_table,
          hostname: resolve_hostname(entry[:ip]),
          flags: entry[:flags]
        }
      end
      
      devices
    end
    
    def active_arp_scan
      devices = []
      ips = generate_ip_range(@subnet)
      
      puts "Sending ARP requests to #{ips.size} addresses...".colorize(:light_blue)
      
      threads = []
      mutex = Mutex.new
      
      ips.each_slice(50) do |batch|
        batch.each do |ip|
          threads << Thread.new do
            begin
              mac = send_arp_request(ip)
              if mac
                mutex.synchronize do
                  devices << {
                    ip: ip,
                    mac: mac,
                    vendor: lookup_vendor(mac),
                    method: :arp_request,
                    hostname: resolve_hostname(ip)
                  }
                  print "."
                end
              end
            rescue
              # Ignore errors for individual IPs
            end
          end
        end
        
        threads.each(&:join)
        threads.clear
        sleep 0.1 # Rate limiting
      end
      
      puts "\n"
      devices
    end
    
    def ping_sweep
      active_ips = []
      mutex      = Mutex.new
      ips        = generate_ip_range(@subnet)

      puts "Ping sweeping #{ips.size} addresses...".colorize(:light_blue)

      threads = ips.each_slice(50).flat_map do |batch|
        batch.map do |ip|
          Thread.new do
            if ping_host(ip.to_s)
              mutex.synchronize { active_ips << ip.to_s }
              print "+"
            end
          end
        end.tap { |ts| ts.each(&:join) }
      end

      puts "\n"
      active_ips
    end
    
    def resolve_hostname(ip)
      Resolv.getname(ip)
    rescue Resolv::ResolvError
      nil
    end
    
    def lookup_vendor(mac)
      return :unknown unless mac
      
      oui = mac[0..7].upcase.gsub('-', ':')
      
      vendor = COMMON_VENDORS[oui]
      return vendor if vendor
      
      @oui_table[oui] || :unknown
    end
    
    def identify_gateway(devices)
      return nil if devices.empty?
      
      sorted = devices.sort_by { |d| IPAddr.new(d[:ip]).to_i }
      
      gateway_candidates = sorted.select do |d|
        d[:ip].end_with?('.1') || d[:ip].end_with?('.254')
      end
      
      gateway_candidates.first || sorted.first
    end
    
    def analyze_device(device)
      vendor = device[:vendor].to_s.downcase
      
      device[:type] = if vendor.include?('apple') || vendor.include?('xiaomi') || vendor.include?('samsung')
                        :mobile
                      elsif vendor.include?('vmware') || vendor.include?('virtualbox') || vendor.include?('qemu')
                        :virtual_machine
                      elsif vendor.include?('raspberry')
                        :iot
                      elsif vendor.include?('cisco') || vendor.include?('ubiquiti') || vendor.include?('netgear')
                        :network_equipment
                      else
                        :unknown
                      end
      
      device[:connection] = guess_connection_type(device)
      device[:risk_score] = calculate_device_risk(device)
    end
    
    private
    
    def detect_local_subnet
      ip = get_local_ip
      mask = get_netmask
      
      return "192.168.1.0/24" unless ip && mask
      
      ipaddr = IPAddr.new(ip)
      maskaddr = IPAddr.new(mask)
      network = ipaddr.mask(maskaddr.to_s)
      
      "#{network}/#{mask_to_cidr(mask)}"
    end
    
    def get_local_ip
      Socket.ip_address_list.find(&:ipv4_private?)&.ip_address
    end
    
    def get_netmask
      case RUBY_PLATFORM
      when /darwin/
        `ifconfig | grep inet | grep -v inet6 | head -1 | awk '{print $4}'`.strip
      when /linux/
        `ip addr show | grep inet | grep -v inet6 | head -1 | awk '{print $2}'`.split('/')[1]
      when /win32|mingw/
        `powershell -Command "(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -match '^192\\.168\\.|^10\\.|^172\\.(1[6-9]|2[0-9]|3[01])\\.' }).PrefixLength"`.strip
      end
    end
    
    def get_local_mac
      case RUBY_PLATFORM
      when /darwin/
        `ifconfig en0 2>/dev/null | grep ether | awk '{print $2}'`.strip
      when /linux/
        `ip link show | grep ether | head -1 | awk '{print $2}'`.strip
      when /win32|mingw/
        `powershell -Command "(Get-NetAdapter | Select-Object -First 1).MacAddress"`.strip.gsub('-', ':')
      end
    end
    
    def mask_to_cidr(mask)
      IPAddr.new(mask).to_i.to_s(2).count('1')
    end
    
    def load_oui_table
      cache_file = File.join(NetworkAnalyzer.root, 'cache', 'oui.txt')
      
      if File.exist?(cache_file) && (Time.now - File.mtime(cache_file)) < 86400 * 30
        parse_oui_file(cache_file)
      else
        COMMON_VENDORS.dup
      end
    end
    
    def parse_oui_file(file)
      vendors = {}
      File.readlines(file).each do |line|
        if line =~ /^([0-9A-F]{2}-[0-9A-F]{2}-[0-9A-F]{2})\s+\(hex\)\s+(.+)/
          oui = $1.gsub('-', ':')
          vendor = $2.strip
          vendors[oui] = vendor
        end
      end
      vendors
    end
    
    def generate_ip_range(subnet)
      net  = IPAddr.new(subnet)
      ips  = net.to_range.map(&:to_s)
      ips  = ips[1..-2] || []
      ips.reject { |ip| ip == @local_ip }
    rescue => e
      []
    end
    
    def parse_macos_arp
      entries = []
      output = `arp -a 2>/dev/null`
      
      output.each_line do |line|
        if line =~ /\? \(([\d.]+)\) at ([0-9a-f:]+) on (\w+)/
          entries << {
            ip: $1,
            mac: $2,
            interface: $3,
            flags: line.include?('permanent') ? :permanent : :dynamic
          }
        end
      end
      
      entries
    end
    
    def parse_linux_arp
      entries = []
      
      if File.exist?('/proc/net/arp')
        File.readlines('/proc/net/arp')[1..-1].each do |line|
          parts = line.split
          next if parts.size < 6
          
          entries << {
            ip: parts[0],
            hw_type: parts[1],
            flags: parts[2] == '0x6' ? :permanent : :dynamic,
            mac: parts[3],
            mask: parts[4],
            device: parts[5]
          }
        end
      else
        output = `ip neigh show 2>/dev/null`
        output.each_line do |line|
          if line =~ /([\d.]+)\s+dev\s+(\w+)\s+lladdr\s+([0-9a-f:]+)\s+(\w+)/
            entries << {
              ip: $1,
              interface: $2,
              mac: $3,
              state: $4.downcase.to_sym
            }
          end
        end
      end
      
      entries
    end
    
    def parse_windows_arp
      entries = []
      output = `arp -a 2>nul`
      
      output.each_line do |line|
        if line =~ /\s+([\d.]+)\s+([0-9a-f-]+)\s+(\w+)/
          entries << {
            ip: $1,
            mac: $2.gsub('-', ':'),
            type: $3.to_sym
          }
        end
      end
      
      entries
    end
    
    def send_arp_request(ip)
      case RUBY_PLATFORM
      when /linux/
        output, _err, _status = Open3.capture3('arping', '-c', '1', '-I', (@interface || 'eth0').to_s, ip.to_s)
        return $1 if output =~ /\[([0-9a-f:]+)\]/
      when /darwin/, /win32|mingw/
        nil
      end
      
      nil
    rescue
      nil
    end
    
    def ping_host(ip)
      argv = if RUBY_PLATFORM =~ /darwin/
               ['ping', '-c', '1', '-W', '1', ip.to_s]
             elsif RUBY_PLATFORM =~ /linux/
               ['ping', '-c', '1', '-W', '1', ip.to_s]
             else
               ['ping', '-n', '1', '-w', '1000', ip.to_s]
             end
      _out, _err, status = Open3.capture3(*argv)
      status.success?
    rescue
      false
    end
    
    def guess_connection_type(device)
      hostname = device[:hostname].to_s.downcase
      
      if hostname.include?('iphone') || hostname.include?('ipad') || hostname.include?('android')
        :wireless
      elsif hostname.include?('desktop') || hostname.include?('server')
        :wired
      elsif device[:vendor].to_s.downcase.include?('apple') && device[:mac]&.start_with?('F0:')
        :wireless
      else
        :unknown
      end
    end
    
    def calculate_device_risk(device)
      score = 0
      score += 10 if device[:vendor] == :unknown
      score += 5  if device[:type] == :virtual_machine
      score += 50 if device[:mac] == @local_mac && device[:ip] != @local_ip
      score -= 5  if device[:ip].to_s.end_with?('.1') && device[:mac]
      score
    end
    
    def display_device_table(devices)
      puts "\n📱 Discovered Devices (#{devices.size})".colorize(:cyan).bold
      puts "=" * 80
      
      rows = devices.sort_by { |d| IPAddr.new(d[:ip]).to_i rescue 0 }.map do |d|
        [
          d[:ip],
          d[:mac] || 'N/A',
          d[:vendor].to_s[0..15],
          d[:hostname] || 'N/A',
          d[:method].to_s,
          d[:connection].to_s
        ]
      end
      
      table = Terminal::Table.new(
        headings: ['IP Address', 'MAC Address', 'Vendor', 'Hostname', 'Method', 'Type'],
        rows: rows
      )
      
      puts table
      
      puts "\n📊 Statistics:".colorize(:light_blue)
      vendors = devices.group_by { |d| d[:vendor] }.sort_by { |_, v| -v.size }
      vendors.first(5).each do |vendor, list|
        puts "  #{vendor}: #{list.size} devices"
      end
    end
  end
end