# lib/network_analyzer/gateway.rb
require 'open3'

module NetworkAnalyzer
  class Gateway
    PING_COUNT = 4
    TRACEROUTE_MAX_HOPS = 30
    
    def self.test(interface)
      tester = new(interface)
      {
        ip: tester.gateway_ip,
        ping_stats: tester.ping_test,
        traceroute: tester.traceroute,
        routing_table: tester.routing_table,
        arp_table: tester.arp_analysis,
        latency_grade: tester.latency_grade,
        packet_loss: tester.packet_loss
      }
    end
    
    def initialize(interface)
      @interface = interface
      @gateway = detect_gateway
    end
    
    def gateway_ip
      @gateway
    end
    
    def ping_test(count = PING_COUNT)
      return { error: 'No gateway detected' } unless @gateway
      
      stats = {
        transmitted: count,
        received: 0,
        loss_percent: 100,
        time_ms: { min: nil, avg: nil, max: nil, stddev: nil },
        individual_times: []
      }
      
      case RUBY_PLATFORM
      when /darwin/
        cmd = "ping -c #{count} -i 0.2 #{@gateway} 2>&1"
      when /linux/
        cmd = "ping -c #{count} -i 0.2 #{@gateway} 2>&1"
      when /win32|mingw/
        cmd = "ping -n #{count} -w 1000 #{@gateway} 2>&1"
      end
      
      output = `#{cmd}`
      
      # Parse ping output
      output.each_line do |line|
        if line =~ /time[=<]([\d.]+)\s*ms/
          time = $1.to_f
          stats[:individual_times] << time
          stats[:received] += 1
        elsif line =~ /(\d+)% packet loss/
          stats[:loss_percent] = $1.to_i
        elsif line =~ /min\/avg\/max.*=?\s*([\d.]+)\/([\d.]+)\/([\d.]+)/
          stats[:time_ms][:min] = $1.to_f
          stats[:time_ms][:avg] = $2.to_f
          stats[:time_ms][:max] = $3.to_f
        elsif line =~ /stddev\s*=\s*([\d.]+)/
          stats[:time_ms][:stddev] = $1.to_f
        end
      end
      
      # Windows için farklı parse
      if RUBY_PLATFORM =~ /win32|mingw/
        if output =~ /Minimum\s*=\s*(\d+)ms.*Maximum\s*=\s*(\d+)ms.*Average\s*=\s*(\d+)ms/
          stats[:time_ms][:min] = $1.to_f
          stats[:time_ms][:max] = $2.to_f
          stats[:time_ms][:avg] = $3.to_f
        end
      end
      
      stats
    end
    
    def traceroute(target = nil)
      target ||= @gateway
      return { error: 'No target specified' } unless target
      
      hops = []
      
      case RUBY_PLATFORM
      when /darwin/
        cmd = "traceroute -m #{TRACEROUTE_MAX_HOPS} -q 1 -w 2 #{target} 2>&1"
      when /linux/
        cmd = "traceroute -m #{TRACEROUTE_MAX_HOPS} -q 1 -w 2 #{target} 2>&1"
      when /win32|mingw/
        cmd = "tracert -h #{TRACEROUTE_MAX_HOPS} -w 2000 #{target} 2>&1"
      end
      
      output = `#{cmd}`
      
      output.each_line do |line|
        hop = parse_traceroute_line(line)
        hops << hop if hop
      end
      
      {
        target: target,
        total_hops: hops.size,
        hops: hops,
        completed: hops.last && hops.last[:ip] == target
      }
    end
    
    def routing_table
      routes = []
      
      case RUBY_PLATFORM
      when /darwin/
        output = `netstat -rn`
        parse_macos_routes(output, routes)
      when /linux/
        output = `ip route show`
        parse_linux_routes(output, routes)
      when /win32|mingw/
        output = `powershell -Command "Get-NetRoute | Select-Object DestinationPrefix, NextHop, InterfaceAlias, RouteMetric | ConvertTo-Csv -NoTypeInformation" 2>nul`
        parse_windows_routes(output, routes)
      end
      
      routes
    end
    
    def arp_analysis
      arp_entries = []
      
      case RUBY_PLATFORM
      when /darwin/, /linux/
        output = `arp -a 2>/dev/null`
        output.each_line do |line|
          if line =~ /\? \(([\d.]+)\) at ([0-9a-f:]+) \[(\w+)\] on (\w+)/
            arp_entries << {
              ip: $1,
              mac: $2,
              type: $3,
              interface: $4
            }
          end
        end
      when /win32|mingw/
        output = `arp -a 2>nul`
        output.each_line do |line|
          if line =~ /([\d.]+)\s+([0-9a-f-]+)\s+(\w+)/
            arp_entries << {
              ip: $1,
              mac: $2.gsub('-', ':'),
              type: $3,
              interface: @interface
            }
          end
        end
      end
      
      # Gateway ARP kontrolü
      gateway_arp = arp_entries.find { |e| e[:ip] == @gateway }
      
      {
        entries: arp_entries,
        gateway_mac: gateway_arp ? gateway_arp[:mac] : nil,
        entry_count: arp_entries.size,
        duplicate_macs: detect_duplicate_macs(arp_entries)
      }
    end
    
    def latency_grade
      ping = ping_test(3)
      avg = ping[:time_ms][:avg]
      
      return :unknown unless avg
      
      case avg
      when 0..5 then :excellent
      when 5..20 then :good
      when 20..50 then :fair
      when 50..100 then :poor
      else :bad
      end
    end
    
    def packet_loss
      ping = ping_test(10)
      ping[:loss_percent]
    end
    
    private
    
    def detect_gateway
      case RUBY_PLATFORM
      when /darwin/
        `route -n get default 2>/dev/null | grep gateway | awk '{print $2}'`.strip
      when /linux/
        `ip route | grep default | head -1 | awk '{print $3}'`.strip
      when /win32|mingw/
        `powershell -Command "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Select-Object -First 1).NextHop"`.strip
      end
    end
    
    def parse_traceroute_line(line)
      case RUBY_PLATFORM
      when /darwin/, /linux/
        #  1  router.local (192.168.1.1)  1.234 ms  1.123 ms  1.098 ms
        if line =~ /^\s*(\d+)\s+([^\s(]+)?\s*\(?([\d.]+)?\)?\s+(.+)/
          {
            hop: $1.to_i,
            hostname: $2,
            ip: $3,
            times: $4.scan(/([\d.]+)\s*ms/).flatten.map(&:to_f)
          }
        end
      when /win32|mingw/
        #  1     1 ms     1 ms     1 ms  192.168.1.1
        if line =~ /^\s*(\d+)\s+(.+)/
          hop_num = $1.to_i
          rest = $2
          
          times = rest.scan(/(\d+)\s*ms/).flatten.map(&:to_i)
          ip = rest[/\d+\.\d+\.\d+\.\d+/]
          
          { hop: hop_num, ip: ip, times: times }
        end
      end
    end
    
    def parse_macos_routes(output, routes)
      output.each_line do |line|
        next if line.start_with?('Routing tables') || line.start_with?('Internet:')
        next if line.strip.empty?
        
        parts = line.split
        next unless parts.size >= 6
        
        routes << {
          destination: parts[0],
          gateway: parts[1],
          flags: parts[2],
          refs: parts[3],
          use: parts[4],
          interface: parts[5]
        }
      end
    end
    
    def parse_linux_routes(output, routes)
      output.each_line do |line|
        parts = line.split
        route = { flags: [] }
        
        parts.each_with_index do |part, idx|
          case part
          when 'default'
            route[:destination] = '0.0.0.0/0'
          when 'via'
            route[:gateway] = parts[idx + 1]
          when 'dev'
            route[:interface] = parts[idx + 1]
          when 'proto'
            route[:protocol] = parts[idx + 1]
          when 'metric'
            route[:metric] = parts[idx + 1].to_i
          when /^[\d.\/]+$/
            route[:destination] ||= part
          end
        end
        
        routes << route if route[:destination]
      end
    end
    
    def parse_windows_routes(output, routes)
      lines = output.split("\n")
      lines[1..-1].each do |line|
        parts = line.split(',')
        next if parts.size < 4
        
        routes << {
          destination: parts[0].gsub('"', ''),
          gateway: parts[1].gsub('"', ''),
          interface: parts[2].gsub('"', ''),
          metric: parts[3].to_i
        }
      end
    end
    
    def detect_duplicate_macs(entries)
      mac_groups = entries.group_by { |e| e[:mac] }
      duplicates = mac_groups.select { |mac, group| group.size > 1 && mac != 'ff:ff:ff:ff:ff:ff' }
      
      duplicates.map do |mac, group|
        {
          mac: mac,
          count: group.size,
          ips: group.map { |g| g[:ip] }
        }
      end
    end
  end
end