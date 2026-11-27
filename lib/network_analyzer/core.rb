# lib/network_analyzer/core.rb
require 'observer'

module NetworkAnalyzer
  class Core
    include Observable  # YENİ: Dashboard bildirim için
    attr_reader :interface, :results, :session_id

    def initialize(interface = nil)
      @interface  = interface || Interface.default
      @results    = {}
      @start_time = Time.now
      @session_id = SecureRandom.uuid[0..7]  # YENİ: Unique session
    end

    # YENİ: Quick mode ve callback desteği
    def full_scan(options = {})
      quick = options[:quick] || false
      
      puts "\n"
      puts "╔══════════════════════════════════════════════════════╗".colorize(:cyan)
      puts "║         NETWORK ANALYZER  v#{VERSION.ljust(27)}║".colorize(:cyan)
      puts "║         Session: #{@session_id.ljust(32)}║".colorize(:cyan)
      puts "╚══════════════════════════════════════════════════════╝".colorize(:cyan)
      puts "  Interface : #{@interface}".colorize(:light_blue)
      puts "  Started   : #{@start_time.strftime('%Y-%m-%d %H:%M:%S')}".colorize(:light_blue)
      puts "  Mode      : #{quick ? 'Quick' : 'Full'}".colorize(:light_blue)
      puts "─" * 56

      # YENİ: Başlangıç bildirimi
      notify(:scan_started, { session: @session_id, interface: @interface, quick: quick })

      run_step(:interface,  '🖧  Interface',      -> { Interface.scan(@interface) })
      run_step(:dhcp,       '📋 DHCP',            -> { DHCP.analyze(@interface) })
      run_step(:gateway,    '🌐 Gateway',         -> { Gateway.test(@interface) })
      run_step(:dns,        '🔤 DNS',             -> { DNS.test_all })
      run_step(:http_tests, '🔒 HTTP/TLS',        -> { HttpTester.test })
      run_step(:ports,      '🔓 Ports',           -> { scan_ports })
      run_step(:devices,    '📱 Devices',         -> { discover_devices })
      
      # Quick mode'da bandwidth atla
      unless quick
        run_step(:bandwidth, '⚡ Bandwidth',      -> { Bandwidth.test })
      else
        @results[:bandwidth] = { skipped: true, reason: 'Quick mode' }
        notify(:step_skipped, { step: :bandwidth, reason: 'Quick mode' })
      end
      
      run_step(:security,   '🛡  Security score', -> { SecurityScorer.calculate(@results) })

      @results[:metadata] = {
        duration:  (Time.now - @start_time).round(2),
        timestamp: Time.now.to_s,
        version:   VERSION,
        interface: @interface,
        session:   @session_id,
        quick:     quick
      }

      # YENİ: Tamamlanma bildirimi
      notify(:scan_completed, @results[:metadata])
      
      puts "\n  ✅ Scan complete in #{@results[:metadata][:duration]}s".colorize(:green)
      puts "  📊 Session: #{@session_id}".colorize(:light_blue)
      
      @results
    end

    # YENİ: Tek modül çalıştır (Dashboard API için)
    def run_module(name, options = {})
      result = case name.to_sym
               when :interface then Interface.scan(@interface)
               when :dhcp then DHCP.analyze(@interface)
               when :gateway then Gateway.test(@interface)
               when :dns then DNS.test_all
               when :http then HttpTester.test
               when :ports then scan_ports(options[:target])
               when :devices then discover_devices
               when :bandwidth then Bandwidth.test
               when :security then SecurityScorer.calculate(@results)
               else { error: "Unknown module: #{name}" }
               end
      
      notify(:module_completed, { module: name, result: result })
      result
    end

    # YENİ: Real-time monitoring (Dashboard için)
    def start_monitoring(options = {})
      interval = options[:interval] || 2
      @monitoring = true
      
      Thread.new do
        while @monitoring
          sample = {
            timestamp: Time.now.to_f,
            bandwidth: sample_bandwidth,
            connections: count_connections,
            alerts: []
          }
          
          notify(:realtime_sample, sample)
          sleep interval
        end
      end
    end

    def stop_monitoring
      @monitoring = false
    end

    private

    def run_step(key, label, fn)
      print "  #{label.ljust(22)}...".colorize(:light_blue)
      $stdout.flush
      
      start_time = Time.now
      
      begin
        @results[key] = fn.call
        elapsed = (Time.now - start_time).round(2)
        
        summary = step_summary(key, @results[key])
        puts " ✓ #{summary} (#{elapsed}s)".colorize(:green)
        
        # YENİ: Adım bildirimi
        notify(:step_completed, { 
          step: key, 
          result: @results[key], 
          elapsed: elapsed,
          session: @session_id 
        })
        
      rescue => e
        elapsed = (Time.now - start_time).round(2)
        puts " ✗ #{e.message[0..50]} (#{elapsed}s)".colorize(:red)
        
        @results[key] = { error: e.message }
        
        # YENİ: Hata bildirimi
        notify(:step_error, { 
          step: key, 
          error: e.message,
          elapsed: elapsed 
        })
      end
    end

    # YENİ: Observer bildirim
    def notify(event, data)
      changed
      notify_observers(event, data)
    end

    def step_summary(key, data)
      return 'error' if data.is_a?(Hash) && data[:error]
      case key
      when :interface
        ip = data[:ipv4] || data.dig(:addresses, 0, :ip) || '?'
        mac = data[:mac] ? data[:mac][0..16] : 'no-mac'
        "IP:#{ip} MAC:#{mac}"
      when :dhcp
        data[:is_dhcp] ? "DHCP srv:#{data.dig(:server, :ip) || '?'}" : 'Static'
      when :gateway
        avg = data.dig(:ping_stats, :time_ms, :avg)
        loss = data.dig(:ping_stats, :loss_percent) || 0
        avg ? "#{data[:ip]} #{avg}ms loss:#{loss}%" : data[:ip]
      when :dns
        ok = data[:tests]&.count { |t| t[:result][:reachable] } || 0
        leak = data.dig(:leak_test, :detected) ? 'LEAK!' : 'OK'
        "#{ok}/#{data[:tests]&.size || 0} srv #{leak}"
      when :http_tests
        tls = data[:tls_version] || 'none'
        redirect = data[:redirects_to_https] ? '→HTTPS' : ''
        "TLS:#{tls} #{redirect}"
      when :ports
        open = data[:open_ports]&.size || 0
        crit = data[:security_alerts]&.count { |a| a[:severity] == :critical } || 0
        crit > 0 ? "#{open}open #{crit}CRIT!" : "#{open}open safe"
      when :devices
        count = data.dig(:stats, :total_found) || data[:devices]&.size || 0
        rogue = data.dig(:rogue_servers, :detected) ? ' ROGUE!' : ''
        "#{count}devs#{rogue}"
      when :bandwidth
        return 'skipped' if data[:skipped]
        dl = data.dig(:download, :speed_mbps)
        ul = data.dig(:upload, :speed_mbps)
        dl ? "↓#{dl} ↑#{ul} Mbps" : 'tested'
      when :security
        "Score:#{data[:overall_score]}/100 Grade:#{data[:grade]}"
      else
        'ok'
      end
    end

    def scan_ports(target = nil)
      target ||= @results.dig(:gateway, :ip) ||
                 @results.dig(:interface, :gateway) ||
                 @results.dig(:interface, :ipv4) ||
                 '127.0.0.1'

      port_range = ((1..1024).to_a + PortScanner::CRITICAL_PORTS.keys).uniq.sort
      PortScanner.scan(target, port_range, threads: 200, timeout: 1)
    end

    def discover_devices
      subnet = @results.dig(:interface, :subnet) ||
               @results.dig(:interface, :network)

      unless subnet
        ip = @results.dig(:interface, :ipv4)
        subnet = ip ? "#{ip.split('.')[0..2].join('.')}.0/24" : '192.168.1.0/24'
      end

      DeviceScanner.scan(subnet)
    end

    # Hızlı bandwidth örneği
    def sample_bandwidth
      # /proc/net/dev parse edilir (Linux)
      if File.exist?('/proc/net/dev')
        lines = File.readlines('/proc/net/dev')
        rx_total = 0
        tx_total = 0
        lines.each do |line|
          next unless line.include?(':')
          parts = line.split(':')[1].split
          rx_total += parts[0].to_i
          tx_total += parts[8].to_i
        end
        { rx: rx_total, tx: tx_total }
      else
        { rx: 0, tx: 0 }
      end
    rescue
      { rx: 0, tx: 0 }
    end

    # YENİ: Aktif bağlantı sayısı
    def count_connections
      `netstat -tn 2>/dev/null | grep ESTABLISHED | wc -l`.to_i
    rescue
      0
    end
  end
end