# lib/network_analyzer/traffic_analyzer.rb
require 'open3'
require 'ipaddr'
require 'resolv'
require 'set'
require_relative 'executable_finder'

module NetworkAnalyzer
  class TrafficAnalyzer

    THRESHOLDS = {
      port_scan_threshold:  20,
      arp_flood_threshold:  30,
      dns_query_threshold:  50,
      large_transfer_mb:    100,
      broadcast_threshold:  50
    }.freeze

    SUSPICIOUS_PORTS = {
      4444  => 'Metasploit default',
      1337  => 'Common backdoor',
      31337 => 'Elite backdoor',
      6667  => 'IRC/botnet C&C',
      9001  => 'Tor relay',
      9050  => 'Tor SOCKS',
      1080  => 'SOCKS proxy',
      4899  => 'Radmin remote admin',
      5555  => 'Android ADB',
      7547  => 'TR-069 router exploit',
      52869 => 'UPnP exploit'
    }.freeze

    def self.monitor(interface: nil, duration: 60, dashboard: false, options: {})
      new(interface: interface, duration: duration, dashboard: dashboard).run
    end

    def initialize(interface: nil, duration: 60, dashboard: false)
      @interface    = interface || detect_interface
      @duration     = duration
      @dashboard    = dashboard
      @hosts        = {}
      @packets      = []
      @conversations = {}
      @alerts       = []
      @seen_ips     = Set.new
      @arp_table    = {}
      @window       = {}
      @mutex        = Mutex.new
      @stop         = false
      @local_subnet = detect_local_subnet
      @gateway_ip   = detect_gateway
      @hostname_cache = {}
    end

    def run
      check_requirements!
      print_banner unless @dashboard

      if @dashboard
        DashboardServer.update_state({
          interface: @interface, gateway: @gateway_ip,
          subnet: @local_subnet, started_at: Time.now.to_s
        })
      end

      capture_thread  = Thread.new { capture_packets }
      analyzer_thread = Thread.new { analyze_loop }

      unless @dashboard
        begin
          @duration.times do |i|
            sleep 1
            break if @stop
            @mutex.synchronize do
              ac = @alerts.size
              as = ac > 0 ? "  ⚠ #{ac} ALERT(S)".colorize(:red) : ""
              print "\r  ⏱ #{(i+1).to_s.rjust(3)}/#{@duration}s  📦 #{@packets.size} pkts  🖥 #{@hosts.size} hosts#{as}    "
              $stdout.flush
            end
          end
        rescue Interrupt
          puts "\n  Stopped.".colorize(:yellow)
        end
        @stop = true
        capture_thread.kill  rescue nil
        analyzer_thread.kill rescue nil
        puts "\n"
        generate_report
      else
        capture_thread.join
      end
    end

    private

    def capture_packets
      return if @capture_disabled

      tcpdump = ExecutableFinder.verified_path('tcpdump')
      return unless tcpdump
      Open3.popen3(tcpdump, '-i', @interface.to_s, '-n', '-l', '-tt', '-e') do |_, stdout, _, _|
        stdout.each_line do |line|
          break if @stop
          parse_line(line.chomp)
        end
      end
    rescue => e
      add_alert(:error, 'Capture Error', e.message, nil)
    end

    def parse_line(line)
      return if line.empty? || line.start_with?('tcpdump')
      ts  = line[/^([\d.]+)/, 1]&.to_f || Time.now.to_f
      now = Time.at(ts)
      @mutex.synchronize do
        if line.include?(' IP ')
          parse_ip(line, now)
        elsif line.include?(' ARP')
          parse_arp(line, now)
        end
      end
    end

    def parse_ip(line, now)
      m = line.match(/IP\s+([\d.]+)(?:\.(\d+))?\s+>\s+([\d.]+)(?:\.(\d+))?/)
      return unless m
      src, sport, dst, dport = m[1], m[2]&.to_i, m[3], m[4]&.to_i
      len   = line[/length (\d+)/, 1]&.to_i || 64
      proto = identify_proto(sport, dport)

      update_host_record(src, len, :out, now)
      update_host_record(dst, len, :in,  now)

      conv_key = [src, dst].sort.join(' <-> ')
      @conversations[conv_key] ||= { bytes: 0, packets: 0 }
      @conversations[conv_key][:bytes]   += len
      @conversations[conv_key][:packets] += 1

      pkt = { src: src, dst: dst, sport: sport, dport: dport, length: len, proto: proto, ts: now }
      @packets << pkt
      @packets.shift if @packets.size > 5000

      update_window(src, dst, sport, dport, now)

      if @dashboard
        DashboardServer.push_packet({ src: src, dst: dst, sport: sport, dport: dport, length: len, proto: proto })
      end
    end

    def parse_arp(line, now)
      if line =~ /Reply ([\d.]+) is-at ([0-9a-f:]+)/i
        ip, mac = $1, $2
        if @arp_table[ip] && @arp_table[ip] != mac
          sev = ip == @gateway_ip ? :critical : :high
          add_alert(sev, 'ARP POISONING DETECTED',
            "#{ip} MAC changed: #{@arp_table[ip]} => #{mac}",
            'Possible MITM attack')
        end
        @arp_table[ip] = mac
      end
      @window[:arp] = (@window[:arp] || 0) + 1
    end

    def update_host_record(ip, bytes, dir, now)
      return if ip.nil? || ip.empty? || ip == '255.255.255.255'
      @hosts[ip] ||= {
        ip: ip, bytes_in: 0, bytes_out: 0, packets: 0,
        ports_seen: Set.new, first_seen: now, last_seen: now,
        hostname: nil, is_local: local_ip?(ip), is_gateway: ip == @gateway_ip
      }
      h = @hosts[ip]
      dir == :in ? h[:bytes_in] += bytes : h[:bytes_out] += bytes
      h[:packets]  += 1
      h[:last_seen] = now

      unless @seen_ips.include?(ip)
        @seen_ips.add(ip)
        if local_ip?(ip) && ip != @gateway_ip
          add_alert(:info, 'NEW HOST DETECTED', "New device on network: #{ip}", nil)
        end
      end

      if @dashboard
        DashboardServer.update_host(h.merge(ports_seen: h[:ports_seen].to_a))
      end
    end

    def update_window(src, dst, sport, dport, now)
      wk = (now.to_i / 10).to_s
      pskey = "ps_#{src}_#{wk}"
      @window[pskey] ||= Set.new
      @window[pskey].add(dport) if dport
      if @window[pskey].size >= THRESHOLDS[:port_scan_threshold]
        add_alert(:high, 'PORT SCAN DETECTED',
          "#{src} scanned #{@window[pskey].size} ports in 10s", 'Block this IP')
        @window[pskey] = Set.new
      end

      if dport && SUSPICIOUS_PORTS[dport]
        add_alert(:high, 'SUSPICIOUS PORT',
          "#{src} => #{dst}:#{dport} (#{SUSPICIOUS_PORTS[dport]})", 'Investigate immediately')
      end

      if dport == 53
        dk = "dns_#{wk}"
        @window[dk] = (@window[dk] || 0) + 1
        if @window[dk] >= THRESHOLDS[:dns_query_threshold]
          add_alert(:medium, 'DNS FLOOD', "#{@window[dk]} DNS queries in 10s", 'Check for DNS tunneling')
          @window[dk] = 0
        end
      end
    end

    def analyze_loop
      loop do
        sleep 15; break if @stop
        @mutex.synchronize { check_anomalies }
      end
    end

    def check_anomalies
      if (@window[:arp] || 0) >= THRESHOLDS[:arp_flood_threshold]
        add_alert(:high, 'ARP FLOOD', "#{@window[:arp]} ARP packets in window", 'Possible DoS')
        @window[:arp] = 0
      end

      @hosts.each do |ip, h|
        mb = (h[:bytes_in] + h[:bytes_out]) / 1_048_576.0
        if mb >= THRESHOLDS[:large_transfer_mb] && !h[:large_alerted]
          h[:large_alerted] = true
          dir = h[:bytes_out] > h[:bytes_in] ? 'uploading' : 'downloading'
          add_alert(:medium, 'LARGE TRANSFER', "#{ip} #{dir} #{mb.round(1)} MB", 'Verify authorization')
        end
      end

      @conversations.each do |conv, data|
        ips = conv.split(' <-> ')
        next unless ips.size == 2
        src, dst = ips
        if local_ip?(src) && !local_ip?(dst) && !data[:exfil_alerted]
          mb = data[:bytes].to_f / 1_048_576
          if mb > 50
            data[:exfil_alerted] = true
            add_alert(:high, 'POSSIBLE DATA EXFILTRATION',
              "#{src} sent #{mb.round(1)} MB to #{dst}", 'Verify this transfer')
          end
        end
      end
    end

    def add_alert(severity, title, detail, recommendation)
      return if @alerts.any? { |a| a[:title] == title && a[:detail] == detail }
      alert = { severity: severity, title: title, detail: detail,
                recommendation: recommendation, timestamp: Time.now }
      @alerts << alert
      if @dashboard
        DashboardServer.push_alert(alert.merge(timestamp: Time.now.to_f))
      elsif %i[critical high].include?(severity)
        c = severity == :critical ? :red : :light_red
        puts "\n  🚨 [#{severity.to_s.upcase}] #{title}: #{detail}".colorize(c)
      end
    end

    def generate_report
      puts "╔══════════════════════════════════════════════════════╗".colorize(:cyan)
      puts "║           TRAFFIC ANALYSIS REPORT                    ║".colorize(:cyan)
      puts "╚══════════════════════════════════════════════════════╝".colorize(:cyan)
      printf "  Packets: %-6d  Hosts: %-4d  Alerts: %d\n", @packets.size, @hosts.size, @alerts.size
      puts "─" * 56

      puts "\n  🖥  Active Hosts".colorize(:cyan).bold
      printf "  %-18s %-8s %-10s %-10s %s\n", 'IP','TYPE','IN','OUT','HOSTNAME'
      puts "  " + "─" * 60
      @hosts.values.sort_by { |h| -(h[:bytes_in]+h[:bytes_out]) }.first(20).each do |h|
        type  = h[:is_gateway] ? '🌐 GW' : h[:is_local] ? '🏠 LAN' : '🌍 WAN'
        color = h[:is_gateway] ? :cyan : h[:is_local] ? :green : :yellow
        printf "  %-18s %-10s %-10s %-10s %s\n",
               h[:ip].colorize(color), type,
               fmt_bytes(h[:bytes_in]), fmt_bytes(h[:bytes_out]),
               (h[:hostname] || '')[0..25]
      end

      if @alerts.any?
        puts "\n  🚨 Alerts".colorize(:red).bold
        @alerts.each do |a|
          c = { critical: :red, high: :light_red, medium: :yellow, info: :cyan }[a[:severity]] || :white
          puts "  [#{a[:severity].to_s.upcase}] #{a[:title]}: #{a[:detail]}".colorize(c)
          puts "    => #{a[:recommendation]}".colorize(:light_blue) if a[:recommendation]
        end
      else
        puts "\n  No anomalies detected.".colorize(:green)
      end

      score = [@alerts.sum { |a| { critical: 30, high: 15, medium: 5 }[a[:severity]] || 1 }, 100].min
      color = score >= 70 ? :red : score >= 40 ? :yellow : :green
      puts "\n  Threat Score: #{score}/100".colorize(color)
      puts "─" * 56
    end

    def print_banner
      puts "\n╔══════════════════════════════════════════════════════╗".colorize(:cyan)
      puts "║      TRAFFIC ANALYZER — PASSIVE MONITORING           ║".colorize(:cyan)
      puts "╚══════════════════════════════════════════════════════╝".colorize(:cyan)
      puts "  Interface: #{@interface}  Duration: #{@duration}s".colorize(:light_blue)
      puts "  Gateway: #{@gateway_ip}  Subnet: #{@local_subnet}".colorize(:light_blue)
      puts "─" * 56
    end

    def check_requirements!
      # Ortak bulucu: PATH, ortam değişkeni ve bilinen kurulum dizinleri.
      @has_tcpdump = ExecutableFinder.available?('tcpdump')
      @has_tshark  = ExecutableFinder.available?('tshark')
      install_hint = if RUBY_PLATFORM =~ /mingw|mswin|windows/i
                       'Install Wireshark (tshark) and Npcap (https://npcap.com)'
                     else
                       'Install with: sudo apt install tcpdump'
                     end

      unless @has_tcpdump || @has_tshark
        if @dashboard
          puts "  Warning: tcpdump not found — packet capture disabled.".colorize(:yellow)
          puts "  #{install_hint}".colorize(:yellow)
          @capture_disabled = true
          return
        else
          puts "  tcpdump not found. #{install_hint}".colorize(:red)
          exit 1
        end
      end

      if RUBY_PLATFORM =~ /mingw|mswin|windows/i
        return
      end

      unless Process.uid == 0
        if @dashboard
          puts "  Warning: Not running as root — packet capture disabled.".colorize(:yellow)
          puts "  For full capture: sudo ./bin/netanalyzer dashboard".colorize(:yellow)
          @capture_disabled = true
        else
          puts "  Root required. Run: sudo ./bin/netanalyzer monitor".colorize(:red)
          exit 1
        end
      end
    end

    def identify_proto(sport, dport)
      port = begin
        [sport, dport].compact.min
      rescue
        nil
      end
      case port
      when 80, 8080       then 'HTTP'
      when 443, 8443      then 'HTTPS'
      when 53             then 'DNS'
      when 22             then 'SSH'
      when 21             then 'FTP'
      when 25, 465, 587   then 'SMTP'
      when 3389           then 'RDP'
      when nil            then 'ICMP'
      else 'TCP/UDP'
      end
    end

    def detect_interface
      case RUBY_PLATFORM
      when /linux/  then `ip route 2>/dev/null | grep default | awk '{print $5}' | head -1`.strip.then { |s| s.empty? ? 'eth0' : s }
      when /darwin/ then `route get default 2>/dev/null | grep interface | awk '{print $2}'`.strip.then { |s| s.empty? ? 'en0' : s }
      else 'eth0'
      end
    end

    def detect_local_subnet
      if RUBY_PLATFORM =~ /mingw|mswin|windows/i
        out = `powershell -NoProfile -Command "(Get-NetIPAddress -AddressFamily IPv4 | Where-Object {$_.IPAddress -ne '127.0.0.1'} | Select-Object -First 1).IPAddress" 2>NUL`
        ip  = out.strip.lines.first.to_s.strip
        return '192.168.1.0/24' if ip.empty?
        "#{ip.sub(/\.\d+$/, '.0')}/24"
      else
        out = `ip addr show 2>/dev/null | grep 'inet ' | grep -v '127.0' | head -1`
        m   = out.match(/inet ([\d.]+)\/(\d+)/)
        return '192.168.1.0/24' unless m
        net = IPAddr.new("#{m[1]}/#{m[2].to_i}").mask(m[2].to_i)
        "#{net}/#{m[2]}"
      end
    rescue
      '192.168.1.0/24'
    end

    def detect_gateway
      if RUBY_PLATFORM =~ /mingw|mswin|windows/i
        `powershell -NoProfile -Command "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1).NextHop" 2>NUL`.strip
      else
        `ip route 2>/dev/null | grep default | awk '{print $3}' | head -1`.strip
      end
    rescue
      ''
    end

    def local_ip?(ip)
      IPAddr.new(ip).private?
    rescue
      false
    end

    def fmt_bytes(b)
      return '0 B' unless b&.positive?
      b >= 1_073_741_824 ? "#{(b/1_073_741_824.0).round(1)} GB" :
      b >= 1_048_576     ? "#{(b/1_048_576.0).round(1)} MB" :
      b >= 1_024         ? "#{(b/1_024.0).round(1)} KB" : "#{b} B"
    end
  end
end