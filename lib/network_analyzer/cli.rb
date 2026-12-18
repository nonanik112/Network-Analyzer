# lib/network_analyzer/cli.rb
require 'thor'

module NetworkAnalyzer
  class CLI < Thor
    package_name "Network Analyzer"
    map "-v" => :version

    desc "scan [OPTIONS]", "Full network analysis"
    option :interface, aliases: '-i'
    option :output,    aliases: '-o'
    option :format,    aliases: '-f', default: 'terminal'
    option :verbose,   aliases: '-V', type: :boolean
    def scan
      LegalFramework.validate!
      analyzer = Core.new(options[:interface])
      results  = analyzer.full_scan
      Reporter.new(results,
        format:  options[:format].to_sym,
        output:  options[:output],
        verbose: options[:verbose]
      ).render
    end

    desc "monitor [OPTIONS]", "Passive traffic analysis & anomaly detection (requires root)"
    option :interface, aliases: '-i', desc: 'Network interface (default: auto-detect)'
    option :duration,  aliases: '-d', type: :numeric, default: 60, desc: 'Seconds to capture (default: 60)'
    def monitor
      LegalFramework.validate!
      require_relative 'traffic_analyzer'
      TrafficAnalyzer.monitor(
        interface: options[:interface],
        duration:  options[:duration].to_i,
        dashboard: false
      )
    end

    desc "dashboard [OPTIONS]", "Launch real-time web dashboard at http://localhost:4567"
    option :interface, aliases: '-i', desc: 'Network interface'
    option :port,      aliases: '-p', type: :numeric, default: 4567, desc: 'HTTP port (default: 4567)'
    def dashboard
      LegalFramework.validate!
      require_relative 'traffic_analyzer'
      require_relative 'dashboard_server'
      require 'sinatra/base'
      require 'faye/websocket'
      require 'thin'

      iface = options[:interface]
      port  = options[:port] || 4567

      puts
      puts " ╔══════════════════════════════════════════════════════╗"
      puts " ║         NETANALYZER — WEB DASHBOARD                  ║"
      puts " ╚══════════════════════════════════════════════════════╝"
      puts "   URL       : http://localhost:#{port}"
      puts "   Interface : #{iface || 'auto-detect'}"
      puts "   Mode      : interactive"
      puts " " + "─" * 54

      # Auto open browser in background
      Thread.new { open_browser("http://localhost:#{port}") }

      # Traffic capture in background (requires root)
      Thread.new do
        TrafficAnalyzer.monitor(
          interface: iface,
          duration:  999_999,
          dashboard: true
        )
      rescue => e
        # Non-fatal — dashboard still works without capture
      end

      # Start web server (blocking)
      DashboardServer.set :port, port
      begin
        DashboardServer.run!
      rescue Errno::EADDRINUSE, Errno::EACCES
        puts
        puts " HATA: #{port} portu kullanımda veya izin verilmiyor."
        puts " Farklı port seçin: ruby bin/netanalyzer dashboard --port #{port == 4567 ? 4599 : port + 1}"
        exit 1
      end
    end

    desc "devices", "Scan connected devices"
    option :interface, aliases: '-i'
    def devices
      LegalFramework.validate!
      scanner = DeviceScanner.new(options[:interface])
      results = { devices: scanner.discover_devices }
      Reporter.new(results, format: :terminal).render
    end

    desc "ports TARGET", "Port scan a target"
    option :range,   aliases: '-r', default: '1-1024'
    option :threads, aliases: '-t', type: :numeric, default: 100
    def ports(target)
      LegalFramework.validate!
      range      = options[:range].split('-').map(&:to_i)
      port_range = ((range[0]..range[1]).to_a + PortScanner::CRITICAL_PORTS.keys).uniq.sort
      results    = PortScanner.scan(target, port_range, threads: options[:threads])
      Reporter.new({ ports: results }, format: :terminal).render
    end

    desc "bandwidth", "Speed & quality test"
    def bandwidth
      results = { bandwidth: Bandwidth.test }
      Reporter.new(results, format: :terminal).render
    end

    desc "security", "Security assessment"
    option :interface, aliases: '-i'
    def security
      LegalFramework.validate!
      iface = Interface.scan(options[:interface])
      target = iface[:gateway] || iface[:ipv4] || '127.0.0.1'
      ports  = PortScanner.quick_scan(target)
      dns    = DNS.test_all
      http   = HttpTester.test
      results = {
        interface:  iface,
        ports:      ports,
        dns:        dns,
        http_tests: http,
        security:   SecurityScorer.calculate({
          interface: iface, ports: ports, dns: dns, http_tests: http
        })
      }
      Reporter.new(results, format: :terminal, verbose: true).render
    end

    desc "version", "Show version and capabilities"
    def version
      puts "Network Analyzer v#{VERSION}  |  Ruby #{RUBY_VERSION}  |  #{RUBY_PLATFORM}"
      rt = Portable.runtime_check
      puts "Root     : #{rt[:root]    ? '✓ Yes' : '✗ No (monitor/dashboard require root)'}"
      puts "tcpdump  : #{rt[:libpcap] ? '✓ Available' : '✗ Not found (install: sudo apt install tcpdump)'}"
      puts "OpenSSL  : #{rt[:openssl]}"
    end

    private

    # ── Platform helpers ─────────────────────────────────────
    def wsl?
      File.exist?('/proc/version') &&
        File.read('/proc/version').downcase.include?('microsoft')
    rescue
      false
    end

    def linux?
      RUBY_PLATFORM.include?('linux') && !wsl?
    end

    def mac?
      RUBY_PLATFORM.include?('darwin')
    end

    def windows?
      RUBY_PLATFORM.include?('mingw') || RUBY_PLATFORM.include?('mswin')
    end

    def open_browser(url)
      sleep 1.5  # Wait for server to start
      if wsl?
        system("cmd.exe /c start #{url} > /dev/null 2>&1")
      elsif mac?
        system("open #{url}")
      elsif linux?
        system("xdg-open #{url} > /dev/null 2>&1")
      end
      # Silently ignore if no browser available
    rescue
      nil
    end
  end
end