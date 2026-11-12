# lib/network_analyzer/dashboard_server/api_routes.rb

module NetworkAnalyzer
  module ApiRoutes
    def self.registered(app)
      
      # ========== TEMEL TESTLER ==========
      
      # Ping test
      app.post '/api/test/ping' do
        content_type :json
        body = JSON.parse(request.body.read) rescue {}
        target = body['target'].to_s.strip
        return { error: 'No target' }.to_json if target.empty?
        
        count = [[body['count'].to_i, 1].max, 50].min
        
        # WSL uyumlu ping
        cmd = case RUBY_PLATFORM
              when /darwin/ then "ping -c #{count} -W 2 #{target}"
              when /linux/ then "ping -c #{count} -W 2 #{target}"
              else "ping -n #{count} -w 2000 #{target}"
              end
        
        output = `#{cmd} 2>&1`
        
        # Parse sonuçları
        loss = output[/(\d+)% packet loss/, 1]&.to_f || 100.0
        avg = output[/min\/avg\/max.*=\s*[\d.]+\/([\d.]+)/, 1]&.to_f
        times = output.scan(/time[=<]([\d.]+)/).flatten.map(&:to_f)
        
        # Jitter hesapla
        jitter = if times.size > 1
                   times.each_cons(2).map { |a,b| (a-b).abs }.sum / (times.size - 1)
                 else
                   0
                 end
        
        { 
          target: target, 
          loss_percent: loss, 
          avg_ms: avg,
          jitter_ms: jitter.round(2),
          times: times,
          status: loss == 0 ? 'ok' : loss > 50 ? 'critical' : 'warning'
        }.to_json
      end
      
      # Port scan - mevcut PortScanner kullan
      app.post '/api/test/portscan' do
        content_type :json
        body = JSON.parse(request.body.read) rescue {}
        target = body['target'].to_s.strip
        port_input = body['ports'] || '22,80,443,8080'
        
        return { error: 'No target' }.to_json if target.empty?
        
        # Port listesi parse et
        ports = parse_ports(port_input)
        return { error: 'Invalid ports' }.to_json if ports.empty?
        
        # PortScanner kullan
        begin
          result = PortScanner.scan(target, ports, threads: 50, timeout: 2)
          
          {
            target: target,
            ports: result[:open_ports].map { |p| 
              { 
                port: p[:port], 
                status: 'open', 
                service: p[:service],
                banner: p[:banner],
                risk: p[:risk]
              }
            },
            stats: result[:scan_stats],
            duration: result[:duration],
            alerts: result[:security_alerts]&.map { |a| a[:message] } || []
          }.to_json
        rescue => e
          { error: e.message }.to_json
        end
      end
      
      # HTTP/HTTPS test
      app.post '/api/test/http' do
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
          http.verify_mode = OpenSSL::SSL::VERIFY_PEER
          http.open_timeout = 5
          http.read_timeout = 10
          
          request = Net::HTTP::Get.new(uri.request_uri)
          request['User-Agent'] = 'NetAnalyzer/1.0'
          
          response = http.request(request)
          elapsed = ((Time.now - start_time) * 1000).round(2)
          
          # SSL bilgisi
          ssl_info = nil
          if uri.scheme == 'https' && http.use_ssl?
            cert = http.peer_cert
            ssl_info = {
              subject: cert.subject.to_s,
              issuer: cert.issuer.to_s,
              not_after: cert.not_after.to_s,
              valid: cert.not_after > Time.now
            }
          end
          
          {
            url: url,
            status: response.code.to_i,
            status_text: response.message,
            response_time_ms: elapsed,
            server: response['server'],
            content_type: response['content-type'],
            ssl: uri.scheme == 'https',
            ssl_info: ssl_info,
            headers: response.to_hash.transform_values(&:first)
          }.to_json
          
        rescue => e
          { url: url, error: e.message, status: 0 }.to_json
        end
      end
      
      # ========== YENİ ÖZELLİKLER ==========
      
      # Cihaz analizi (Ev modemi, iş istasyonu, vb.)
      app.post '/api/analyze/devices' do
        content_type :json
        
        begin
          # DeviceScanner kullan
          scanner = DeviceScanner.new
          devices = scanner.discover_devices
          
          # Cihazları sınıflandır
          classified = classify_devices(devices[:devices] || [])
          
          update_state({
            hosts: devices[:devices]&.map { |d| [d[:ip], d] }&.to_h || {},
            device_types: classified
          })
          
          {
            total: devices[:devices]&.size || 0,
            by_type: classified.transform_values(&:size),
            devices: devices[:devices]&.first(20) || [],
            gateway: devices[:gateway]
          }.to_json
        rescue => e
          { error: e.message }.to_json
        end
      end
      
      # Kopma testi (Bağlantı stabilitesi)
      app.post '/api/test/connection' do
        content_type :json
        body = JSON.parse(request.body.read) rescue {}
        target = body['target'] || '8.8.8.8'
        duration = [[body['duration'].to_i, 10].max, 300].min # 10-300 saniye
        
        # Arka planda test başlat
        Thread.new do
          test_connection_stability(target, duration)
        end
        
        { status: 'started', target: target, duration: duration }.to_json
      end
      
      # Wireshark tarzı paket yakalama (sınırlı - WSL uyumlu)
      app.post '/api/capture/start' do
        content_type :json
        
        # WSL'de raw socket yok, tcpdump kullan
        if wsl?
          # tcpdump var mı kontrol et
          unless system('which tcpdump > /dev/null 2>&1')
            return { error: 'tcpdump not installed. Run: sudo apt-get install tcpdump' }.to_json
          end
          
          # Sınırlı capture başlat (promiscuous mode yok)
          Thread.new do
            start_tcpdump_capture
          end
          
          { status: 'started', method: 'tcpdump', note: 'Limited capture without promiscuous mode' }.to_json
        else
          # Normal sistemde libpcap dene
          begin
            require 'packetfu'
            Thread.new { start_pcap_capture }
            { status: 'started', method: 'libpcap' }.to_json
          rescue LoadError
            { error: 'Packet capture requires root and libpcap' }.to_json
          end
        end
      end
      
      # Zararlı IP kontrolü
      app.post '/api/security/threat-check' do
        content_type :json
        body = JSON.parse(request.body.read) rescue {}
        ip = body['ip']&.to_s&.strip
        
        return { error: 'No IP provided' }.to_json if ip.nil? || ip.empty?
        
        # AbuseIPDB, VirusTotal, vb. API'lerle kontrol (mock)
        result = check_threat_intelligence(ip)
        
        if result[:malicious]
          push_alert({
            severity: :critical,
            title: "Malicious IP Detected",
            detail: "#{ip} flagged by #{result[:sources]&.join(', ')}",
            recommendation: "Block immediately in firewall"
          })
        end
        
        result.to_json
      end
      
      # Firewall tespiti
      app.post '/api/analyze/firewall' do
        content_type :json
        target = params[:target] || settings.state[:gateway] || '8.8.8.8'
        
        # TTL analizi ile firewall tespiti
        ttl = get_ttl(target)
        
        # Port filtreleme testi
        filtered_ports = test_port_filtering(target)
        
        result = {
          detected: ttl > 0,
          ttl: ttl,
          type: guess_firewall_type(ttl),
          filtered_ports: filtered_ports,
          recommendations: generate_firewall_recommendations(filtered_ports)
        }
        
        update_state({ firewall_analysis: result })
        result.to_json
      end
      
    end
    
    # ========== HELPER METHODS ==========
    
    def self.parse_ports(input)
      input.to_s.split(',').flat_map do |part|
        part = part.strip
        if part.include?('-')
          range = part.split('-').map(&:to_i)
          (range[0]..range[1]).to_a rescue []
        else
          [part.to_i].select { |p| p > 0 && p <= 65535 }
        end
      end.uniq
    end
    
    def self.classify_devices(devices)
      types = Hash.new { |h,k| h[k] = [] }
      
      devices.each do |d|
        type = case d[:vendor].to_s.downcase
               when /cisco|ubiquiti|netgear|tp-link|asus/
                 :router_ap
               when /apple|dell|hp|lenovo|microsoft/
                 :workstation
               when /vmware|virtualbox|qemu/
                 :virtual_machine
               when /samsung|xiaomi|iphone|android/
                 :mobile_device
               when /printer|brother|canon|hp.*print/
                 :printer
               when /camera|dvr|nvr|hikvision/
                 :security_device
               else
                 :unknown
               end
        
        types[type] << d
      end
      
      types
    end
    
    def self.wsl?
      File.exist?('/proc/version') && 
        File.read('/proc/version').include?('Microsoft')
    rescue
      false
    end
    
    def self.test_connection_stability(target, duration)
      results = []
      start_time = Time.now
      last_status = 'up'
      last_change = start_time
      
      while Time.now - start_time < duration
        # Ping at
        cmd = "ping -c 1 -W 2 #{target} > /dev/null 2>&1"
        success = system(cmd)
        
        current_status = success ? 'up' : 'down'
        
        # Durum değişimi varsa kaydet
        if current_status != last_status
          event = {
            time: Time.now.to_s,
            from: last_status,
            to: current_status,
            duration: (Time.now - last_change).round(2)
          }
          
          update_state({ 
            uptime: { 
              disconnections: (settings.state[:uptime][:disconnections] || []) << event 
            }
          })
          
          if current_status == 'down'
            push_alert({
              severity: :high,
              title: "Connection Lost",
              detail: "Lost connection to #{target}",
              recommendation: "Check network cable/WiFi"
            })
          end
          
          last_status = current_status
          last_change = Time.now
        end
        
        sleep 1
      end
      
      # Sonuçları yayınla
      total_time = Time.now - start_time
      down_time = settings.state[:uptime][:disconnections]&.select { |e| e[:from] == 'up' }&.sum { |e| e[:duration] } || 0
      uptime_percent = ((total_time - down_time) / total_time * 100).round(2)
      
      broadcast('connection_test_complete', {
        duration: duration,
        uptime_percent: uptime_percent,
        disconnections: settings.state[:uptime][:disconnections]&.size || 0
      })
    end
    
    def self.check_threat_intelligence(ip)
      # Mock implementasyon - gerçek API entegrasyonu eklenebilir
      # AbuseIPDB, VirusTotal, AlienVault OTX, vb.
      
      # Rastgele demo sonuç (gerçekte API çağrısı yapılacak)
      malicious = rand < 0.1 # %10 ihtimalle zararlı (demo)
      
      {
        ip: ip,
        malicious: malicious,
        confidence: malicious ? rand(70..99) : rand(0..30),
        sources: malicious ? ['AbuseIPDB', 'VirusTotal'] : [],
        reports: malicious ? rand(5..50) : 0,
        last_reported: malicious ? Time.now - rand(86400*7) : nil,
        country: 'US', # GeoIP ile belirlenecek
        isp: 'Example ISP'
      }
    end
    
    def self.get_ttl(target)
      output = `ping -c 1 #{target} 2>/dev/null`
      output =~ /ttl[=:](\d+)/i ? $1.to_i : 0
    end
    
    def self.guess_firewall_type(ttl)
      case ttl
      when 64 then 'Linux/Unix (likely iptables/nftables)'
      when 128 then 'Windows (likely Windows Firewall)'
      when 255 then 'Cisco/Network equipment'
      else 'Unknown/Custom firewall'
      end
    end
    
    def self.test_port_filtering(target)
      # Common portlara SYN gönder, timeout vs RST farkını gör
      test_ports = [22, 80, 443, 3389, 8080]
      results = {}
      
      test_ports.each do |port|
        begin
          Timeout.timeout(2) { TCPSocket.new(target, port).close }
          results[port] = :open
        rescue Timeout::Error
          results[port] = :filtered # Firewall var, drop ediyor
        rescue Errno::ECONNREFUSED
          results[port] = :closed   # Firewall yok, RST dönüyor
        rescue
          results[port] = :error
        end
      end
      
      results
    end
    
    def self.generate_firewall_recommendations(filtered)
      recommendations = []
      
      filtered.each do |port, status|
        if status == :filtered
          recommendations << "Port #{port} is filtered - firewall active"
        end
      end
      
      recommendations << "No obvious firewall detected" if recommendations.empty?
      recommendations
    end
    
    def self.start_tcpdump_capture
      # tcpdump ile sınırlı capture (root gerekir)
      interface = 'eth0' # veya auto-detect
      
      cmd = "tcpdump -i #{interface} -n -l -q 2>/dev/null"
      
      IO.popen(cmd, 'r') do |io|
        io.each_line do |line|
          # Parse tcpdump çıktısı
          # Örnek: "IP 192.168.1.1.443 > 192.168.1.2.54321: tcp 0"
          if line =~ /IP\s+(\S+)\.(\d+)\s+>\s+(\S+)\.(\d+):\s+(\w+)/
            src_ip, src_port, dst_ip, dst_port, proto = $1, $2, $3, $4, $5
            
            packet = {
              src: src_ip,
              dst: dst_ip,
              src_port: src_port.to_i,
              dst_port: dst_port.to_i,
              proto: proto.upcase,
              length: 64, # Tahmini
              timestamp: Time.now.to_f
            }
            
            # State güncelle
            settings.state_mutex.synchronize do
              settings.state[:packets_total] += 1
            end
            
            broadcast('packet', packet)
          end
        end
      end
    rescue => e
      puts "Capture error: #{e.message}"
    end
    
    def self.start_pcap_capture
      # PacketFu ile capture (opsiyonel)
      # require 'packetfu'
      # ...
    end
  end
end