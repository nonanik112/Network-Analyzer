# lib/network_analyzer/port_scanner.rb
require 'socket'
require 'timeout'

module NetworkAnalyzer
  class PortScanner
    CRITICAL_PORTS = {
      21   => { service: 'FTP',           risk: :high,     description: 'Plaintext credentials' },
      22   => { service: 'SSH',           risk: :low,      description: 'Secure if configured properly' },
      23   => { service: 'Telnet',        risk: :critical, description: 'Plaintext, no encryption' },
      25   => { service: 'SMTP',          risk: :medium,   description: 'Mail transfer' },
      53   => { service: 'DNS',           risk: :low,      description: 'Domain Name System' },
      80   => { service: 'HTTP',          risk: :medium,   description: 'No encryption' },
      110  => { service: 'POP3',          risk: :medium,   description: 'Plaintext mail' },
      135  => { service: 'MSRPC',         risk: :high,     description: 'Microsoft RPC' },
      139  => { service: 'NetBIOS',       risk: :high,     description: 'Legacy Windows' },
      143  => { service: 'IMAP',          risk: :medium,   description: 'Mail access' },
      443  => { service: 'HTTPS',         risk: :low,      description: 'Encrypted HTTP' },
      445  => { service: 'SMB',           risk: :high,     description: 'Windows file sharing' },
      993  => { service: 'IMAPS',         risk: :low,      description: 'IMAP over SSL' },
      995  => { service: 'POP3S',         risk: :low,      description: 'POP3 over SSL' },
      1433 => { service: 'MSSQL',         risk: :high,     description: 'Microsoft SQL Server' },
      1521 => { service: 'Oracle',        risk: :high,     description: 'Oracle Database' },
      3306 => { service: 'MySQL',         risk: :high,     description: 'MySQL Database' },
      3389 => { service: 'RDP',           risk: :high,     description: 'Remote Desktop' },
      5432 => { service: 'PostgreSQL',    risk: :high,     description: 'PostgreSQL Database' },
      5900 => { service: 'VNC',           risk: :high,     description: 'Often unencrypted' },
      6379 => { service: 'Redis',         risk: :critical, description: 'Often no auth' },
      8080 => { service: 'HTTP-Alt',      risk: :medium,   description: 'Alternative HTTP' },
      8443 => { service: 'HTTPS-Alt',     risk: :low,      description: 'Alternative HTTPS' },
      9200 => { service: 'Elasticsearch', risk: :critical, description: 'Often exposed without auth' },
      27017 => { service: 'MongoDB',      risk: :critical, description: 'Check for auth' }
    }.freeze

    def self.scan(target, port_range = (1..1024), options = {})
      new(target, options).scan_ports(port_range)
    end

    def self.quick_scan(target)
      scan(target, CRITICAL_PORTS.keys, timeout: 2, threads: 50)
    end

    def initialize(target, options = {})
      @target  = target
      @timeout = options[:timeout] || 2
      @threads = options[:threads] || 100
    end

    def scan_ports(port_range)
      ports = port_range.to_a
      results = {
        target:          @target,
        start_time:      Time.now,
        total_ports:     ports.size,
        open_ports:      [],
        closed_count:    0,
        filtered_count:  0,
        security_alerts: []
      }

      puts "\n🔍 Scanning #{@target} — #{ports.size} ports".colorize(:cyan)

      mutex   = Mutex.new
      threads = []

      ports.each do |port|
        threads << Thread.new do
          info = probe_port(port)
          mutex.synchronize do
            if info
              results[:open_ports] << info
              print "\r  ✓ #{results[:open_ports].size} open — last: #{port}/#{info[:service]}    "
            else
              results[:closed_count] += 1
            end
          end
        end

        if threads.size >= @threads
          threads.each(&:join)
          threads.clear
        end
      end

      threads.each(&:join)

      results[:end_time]        = Time.now
      results[:duration]        = (results[:end_time] - results[:start_time]).round(2)
      results[:security_alerts] = generate_security_alerts(results[:open_ports])

      display_summary(results)
      results
    end

    private

    def probe_port(port)
      Timeout.timeout(@timeout) do
        sock = TCPSocket.new(@target, port)
        banner = grab_banner(sock, port)
        sock.close rescue nil

        known   = CRITICAL_PORTS[port]
        service = known ? known[:service] : (guess_service_from_banner(banner) || "unknown(#{port})")
        risk    = known ? known[:risk]    : :unknown

        {
          port:             port,
          state:            :open,
          service:          service,
          risk:             risk,
          risk_description: known ? known[:description] : nil,
          banner:           banner,
          version:          extract_version(banner)
        }
      end
    rescue Errno::ECONNREFUSED, Errno::EHOSTUNREACH,
           Errno::ENETUNREACH,  Errno::ETIMEDOUT,
           Timeout::Error
      nil
    rescue => _e
      nil
    end

    def grab_banner(sock, port)
      banner = nil
      Timeout.timeout(1.5) { banner = sock.gets&.chomp&.strip }
      return banner if banner && !banner.empty?

      probe = case port
              when 21       then "USER anonymous\r\n"
              when 25       then "EHLO probe.local\r\n"
              when 80, 8080 then "HEAD / HTTP/1.0\r\nHost: #{@target}\r\n\r\n"
              when 110      then "USER probe\r\n"
              when 143      then "A001 CAPABILITY\r\n"
              end

      if probe
        sock.write(probe) rescue nil
        Timeout.timeout(1.5) { banner = sock.read(256)&.lines&.first&.chomp&.strip rescue nil }
      end
      banner
    rescue
      nil
    end

    def guess_service_from_banner(banner)
      return nil unless banner
      return 'SSH'  if banner.include?('SSH')
      return 'FTP'  if banner.include?('FTP')
      return 'SMTP' if banner.include?('SMTP') || banner.include?('ESMTP')
      return 'HTTP' if banner.include?('HTTP')
      return 'POP3' if banner.include?('POP3')
      return 'IMAP' if banner.include?('IMAP')
      nil
    end

    def extract_version(banner)
      return nil unless banner
      banner.match(/(\d+\.\d+[\.\d\w\-]*)/)&.captures&.first
    end

    def generate_security_alerts(open_ports)
      alerts    = []
      port_nums = open_ports.map { |p| p[:port] }

      open_ports.each do |p|
        case p[:risk]
        when :critical
          alerts << {
            severity:       :critical,
            port:           p[:port],
            service:        p[:service],
            message:        "CRITICAL: #{p[:service]} on port #{p[:port]} — #{p[:risk_description]}",
            recommendation: "Disable immediately or restrict with firewall"
          }
        when :high
          alerts << {
            severity:       :high,
            port:           p[:port],
            service:        p[:service],
            message:        "HIGH RISK: #{p[:service]} on port #{p[:port]} — #{p[:risk_description]}",
            recommendation: "Review configuration and restrict access"
          }
        end
      end

      if port_nums.include?(23) && port_nums.include?(21)
        alerts << {
          severity:       :critical,
          message:        "Telnet (23) + FTP (21) both open — multiple plaintext protocols",
          recommendation: "Replace with SSH and SFTP immediately"
        }
      end

      if port_nums.include?(445) && port_nums.include?(139)
        alerts << {
          severity:       :high,
          message:        "SMB (445) + NetBIOS (139) both open — legacy exposure",
          recommendation: "Disable NetBIOS, use SMB3 with encryption"
        }
      end

      db_exposed = port_nums & [3306, 5432, 1433, 27017, 6379, 9200]
      if db_exposed.any?
        alerts << {
          severity:       :critical,
          message:        "Database ports exposed: #{db_exposed.join(', ')}",
          recommendation: "Bind to localhost only or use VPN"
        }
      end

      alerts
    end

    def display_summary(results)
      puts "\n\n📊 Port Scan — #{@target}".colorize(:cyan).bold
      puts "─" * 58
      printf "  %-12s %s\n", "Duration:",  "#{results[:duration]}s"
      printf "  %-12s %s\n", "Scanned:",   results[:total_ports]
      printf "  %-12s %s\n", "Open:",      results[:open_ports].size.to_s.colorize(:green)
      printf "  %-12s %s\n", "Closed:",    results[:closed_count].to_s.colorize(:red)

      if results[:open_ports].any?
        puts "\n  #{"PORT".ljust(8)} #{"SERVICE".ljust(16)} #{"RISK".ljust(10)} BANNER"
        puts "  " + "─" * 60
        results[:open_ports].sort_by { |p| p[:port] }.each do |p|
          color = { critical: :red, high: :light_red,
                    medium: :yellow, low: :green }[p[:risk]] || :white
          banner_str = p[:banner] ? p[:banner][0..38] : ""
          puts "  #{p[:port].to_s.ljust(8).colorize(color)}" \
               "#{p[:service].to_s.ljust(16)}" \
               "#{p[:risk].to_s.ljust(10).colorize(color)}" \
               "#{banner_str}"
        end
      else
        puts "\n  No open ports found.".colorize(:green)
      end

      if results[:security_alerts].any?
        puts "\n  ⚠️  Security Alerts:".colorize(:red).bold
        results[:security_alerts].each do |a|
          color = a[:severity] == :critical ? :red : :yellow
          puts "  [#{a[:severity].to_s.upcase}] #{a[:message]}".colorize(color)
          puts "    → #{a[:recommendation]}".colorize(:light_blue) if a[:recommendation]
        end
      end
      puts ""
    end
  end
end