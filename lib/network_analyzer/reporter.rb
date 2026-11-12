# lib/network_analyzer/reporter.rb
require 'json'
require 'terminal-table'
require 'colorize'

module NetworkAnalyzer
  class Reporter
    SEVERITY_COLORS = {
      critical: :red,
      high:     :light_red,
      medium:   :yellow,
      low:      :light_blue,
      info:     :white
    }.freeze

    def initialize(results, options = {})
      @results     = results
      @format      = options[:format] || :terminal
      @output_file = options[:output]
      @verbose     = options[:verbose] || false
    end

    def render
      case @format
      when :json then render_json
      when :html then render_html
      else render_terminal
      end
    end

    def render_terminal
      out = []
      out << section_interface
      out << section_dhcp
      out << section_gateway
      out << section_dns
      out << section_http
      out << section_ports
      out << section_devices
      out << section_bandwidth
      out << section_security
      out << footer

      full = out.compact.reject(&:empty?).join("\n")

      if @output_file
        File.write(@output_file, strip_colors(full))
        puts "Report saved to: #{@output_file}".colorize(:green)
      else
        puts full
      end
      full
    end

    def render_json
      json = JSON.pretty_generate(@results)
      @output_file ? (File.write(@output_file, json); puts "Saved: #{@output_file}") : puts(json)
    end

    def render_html
      html = build_html
      @output_file ? (File.write(@output_file, html); puts "Saved: #{@output_file}") : puts(html)
    end

    private

    # ─── Sections ──────────────────────────────────────────────

    def section_interface
      iface = @results[:interface]
      return "" unless iface && !iface[:error]

      rows = [
        ['Interface', iface[:name]],
        ['Status',    iface[:status].to_s.upcase.colorize(iface[:status] == :up ? :green : :red)],
        ['MAC',       iface[:mac] || 'N/A'],
        ['MTU',       iface[:mtu] || 'N/A']
      ]

      (iface[:addresses] || []).each do |a|
        rows << ["IP (#{a[:version]})", "#{a[:ip]}#{a[:prefix] ? "/#{a[:prefix]}" : ''}"]
      end

      rows << ['Gateway',    iface[:gateway]    || 'N/A']
      rows << ['Subnet',     iface[:subnet]     || 'N/A']
      rows << ['Encryption', iface[:encryption] || 'Wired / N/A']

      make_table("🖧  Network Interface", ['Property', 'Value'], rows)
    end

    def section_dhcp
      d = @results[:dhcp]
      return "" unless d && !d[:error]

      rows = [
        ['Type',   d[:is_dhcp] ? 'DHCP'.colorize(:green) : 'Static'.colorize(:yellow)],
        ['Server', d.dig(:server, :ip) || 'N/A']
      ]

      lease = d.dig(:lease_info, :active_lease)
      if lease
        rows << ['Lease ends',  lease[:ends].to_s]
        rows << ['Remaining',   time_remaining(lease[:ends])]
      end

      if d.dig(:rogue_servers, :detected)
        rows << ['⚠ Rogue DHCP', 'DETECTED!'.colorize(:red)]
      end

      make_table("📋 DHCP", ['Property', 'Value'], rows)
    end

    def section_gateway
      gw = @results[:gateway]
      return "" unless gw && !gw[:error]

      ping = gw[:ping_stats] || {}
      rows = [
        ['Gateway IP',    gw[:ip] || 'N/A'],
        ['Latency (avg)', "#{ping.dig(:time_ms, :avg)&.round(2) || 'N/A'} ms"],
        ['Latency (min)', "#{ping.dig(:time_ms, :min)&.round(2) || 'N/A'} ms"],
        ['Latency (max)', "#{ping.dig(:time_ms, :max)&.round(2) || 'N/A'} ms"],
        ['Packet Loss',   "#{ping[:loss_percent] || 0}%"],
        ['Grade',         latency_grade(ping.dig(:time_ms, :avg))]
      ]

      make_table("🌐 Gateway", ['Property', 'Value'], rows)
    end

    def section_dns
      dns = @results[:dns]
      return "" unless dns && !dns[:error]

      rows = (dns[:tests] || []).map do |t|
        r = t[:result]
        [
          t[:server],
          r[:reachable] ? '✓'.colorize(:green) : '✗'.colorize(:red),
          r[:response_time_ms] ? "#{r[:response_time_ms]} ms" : 'N/A',
          r[:supports_dot]  ? 'DoT'.colorize(:green)  : '',
          r[:supports_doh]  ? 'DoH'.colorize(:green)  : ''
        ]
      end

      out = make_table("🔤 DNS Servers", ['Server', 'Status', 'Latency', 'DoT', 'DoH'], rows)

      if dns.dig(:leak_test, :risks)&.any?
        out += "\n  ⚠️  DNS LEAK DETECTED:\n".colorize(:red)
        dns[:leak_test][:risks].each { |r| out += "    • #{r}\n".colorize(:red) }
      end

      out
    end

    def section_http
      http = @results[:http_tests]
      return "" unless http && !http[:error]

      cert = http[:certificate] || {}
      rows = [
        ['TLS Version',   http[:tls_version] || 'N/A'],
        ['Certificate',   cert[:valid] ? "✓ Valid (#{cert[:expires_in]} days left)".colorize(:green) : '✗ Invalid'.colorize(:red)],
        ['Issuer',        cert[:issuer]&.slice(0, 50) || 'N/A'],
        ['HTTP→HTTPS',    http.dig(:http_redirect, :redirects_to_https) ? '✓ Yes'.colorize(:green) : '✗ No'.colorize(:yellow)],
        ['Captive Portal',http.dig(:captive_portal, :detected) ? '⚠ Detected'.colorize(:red) : '✓ None'.colorize(:green)]
      ]

      make_table("🔒 HTTP / TLS", ['Property', 'Value'], rows)
    end

    def section_ports
      ports = @results[:ports]
      return "" unless ports && !ports[:error]

      open = ports[:open_ports] || []

      if open.empty?
        return "\n  🔓 Ports: No open ports found on gateway (firewall active)\n".colorize(:green)
      end

      rows = open.first(20).map do |p|
        color = { critical: :red, high: :light_red, medium: :yellow, low: :green }[p[:risk]] || :white
        [
          p[:port].to_s.colorize(color),
          p[:service] || '?',
          p[:state].to_s.upcase.colorize(:green),
          p[:risk].to_s.upcase.colorize(color),
          (p[:banner] || '')[0..35]
        ]
      end

      out = make_table("🔓 Open Ports (#{open.size})", ['Port', 'Service', 'State', 'Risk', 'Banner'], rows)

      alerts = (ports[:security_alerts] || []).select { |a| %i[critical high].include?(a[:severity]) }
      if alerts.any?
        out += "\n  🚨 Security Alerts:\n".colorize(:red).bold
        alerts.each do |a|
          out += "    [#{a[:severity].to_s.upcase}] #{a[:message]}\n".colorize(:red)
          out += "      → #{a[:recommendation]}\n".colorize(:light_blue) if a[:recommendation]
        end
      end

      out
    end

    def section_devices
      devs = @results[:devices]
      return "" unless devs && !devs[:error]

      list = devs[:devices] || []

      if list.empty?
        note = devs[:note] ? " (#{devs[:note]})" : ""
        return "\n  📱 Devices: None discovered#{note}\n".colorize(:yellow)
      end

      rows = list.first(20).map do |d|
        [
          d[:ip]      || 'N/A',
          d[:mac]     || 'N/A',
          d[:vendor].to_s[0..16],
          d[:hostname]|| 'N/A',
          d[:type].to_s
        ]
      end

      total = devs.dig(:stats, :total_found) || list.size
      make_table("📱 Network Devices (#{total} found)", ['IP', 'MAC', 'Vendor', 'Hostname', 'Type'], rows)
    end

    def section_bandwidth
      bw = @results[:bandwidth]
      return "" unless bw && !bw[:error]

      dl  = bw[:download]  || {}
      lat = bw[:latency]   || {}
      jit = bw[:jitter]    || {}
      pkt = bw[:packet_loss] || {}
      qs  = bw[:quality_score] || {}

      rows = [
        ['Download',     "#{dl[:speed_mbps] || 'N/A'} Mbps  (#{dl[:grade]})"],
        ['Latency',      "#{lat[:avg_ms] || 'N/A'} ms  (min:#{lat[:min_ms]} max:#{lat[:max_ms]})"],
        ['Jitter',       "#{jit[:jitter_ms] || 'N/A'} ms  (#{jit[:grade]})"],
        ['Packet Loss',  "#{pkt[:loss_percent] || 0}%  (#{pkt[:grade]})"],
        ['MTU',          "#{bw.dig(:mtu, :optimal_mtu) || 'N/A'} bytes  (#{bw.dig(:mtu, :status)})"],
        ['Quality Score',"#{qs[:score] || 'N/A'}/100  Grade: #{qs[:grade]}"]
      ]

      make_table("⚡ Bandwidth & Quality", ['Metric', 'Value'], rows)
    end

    def section_security
      sec = @results[:security]
      return "" unless sec && !sec[:error]

      score = sec[:overall_score]
      grade = sec[:grade]
      risk  = sec[:risk_level]

      color = score >= 90 ? :green : score >= 70 ? :yellow : score >= 50 ? :light_red : :red

      lines = []
      lines << ""
      lines << "╔══════════════════════════════════════════════════════════════╗".colorize(color)
      lines << ("║" + "  SECURITY SCORE: #{score}/100  [Grade: #{grade}]".center(62) + "║").colorize(color)
      lines << ("║" + "  Risk Level: #{risk.to_s.upcase}".center(62) + "║").colorize(color)
      lines << "╚══════════════════════════════════════════════════════════════╝".colorize(color)

      # Category breakdown
      if sec[:categories]
        lines << "\n  Category Breakdown:".colorize(:cyan)
        sec[:categories].each do |cat, data|
          bar   = progress_bar(data[:score], data[:max] || 20)
          c     = data[:score].to_i > 0 ? :green : :red
          lines << "    #{cat.to_s.ljust(14)} #{bar} #{data[:score].to_s.rjust(4)}/#{data[:max]}".colorize(c)
        end
      end

      # Top recommendations
      recs = sec[:recommendations] || []
      if recs.any?
        lines << "\n  Top Recommendations:".colorize(:cyan)
        recs.first(5).each do |r|
          c = r[:priority] == :critical ? :red : :yellow
          lines << "    [#{r[:priority].to_s.upcase}] #{r[:issue]}".colorize(c)
          lines << "      → #{r[:action]}".colorize(:light_blue) if r[:action]
        end
      end

      # All findings
      if @verbose && sec[:findings]&.any?
        lines << "\n  All Findings:".colorize(:cyan)
        sec[:findings].each do |f|
          c = SEVERITY_COLORS[f[:severity]] || :white
          icon = f[:type] == :positive ? '✓' : '!'
          lines << "    [#{icon}] #{f[:message]}".colorize(c)
        end
      end

      lines.join("\n") + "\n"
    end

    def footer
      "\n" + "─" * 66 +
        "\n" + "  Network Analyzer v#{NetworkAnalyzer::VERSION}  |  #{Time.now.strftime('%Y-%m-%d %H:%M')}".colorize(:light_black) +
        "\n" + "─" * 66 + "\n"
    end

    # ─── Helpers ───────────────────────────────────────────────

    def make_table(title, headings, rows)
      safe_rows = (rows || []).map { |r| r.map { |c| c.to_s } }
      table = Terminal::Table.new(
        title:    title,
        headings: headings,
        rows:     safe_rows
      )
      "\n#{table}\n"
    rescue => e
      "\n  [#{title}] Error rendering table: #{e.message}\n"
    end

    def progress_bar(value, max, width: 12)
      return '[' + '?' * width + ']' unless max&.positive?
      filled = [[((value.to_f / max) * width).round, 0].max, width].min
      '[' + ('█' * filled) + ('░' * (width - filled)) + ']'
    end

    def latency_grade(avg_ms)
      return 'N/A' unless avg_ms
      case avg_ms
      when 0..10  then 'Excellent'.colorize(:green)
      when 10..30 then 'Good'.colorize(:light_blue)
      when 30..100 then 'Fair'.colorize(:yellow)
      else 'Poor'.colorize(:red)
      end
    end

    def time_remaining(end_time)
      return 'N/A' unless end_time.is_a?(Time)
      remaining = end_time - Time.now
      return 'Expired' if remaining <= 0
      h = (remaining / 3600).to_i
      m = ((remaining % 3600) / 60).to_i
      "#{h}h #{m}m"
    end

    def strip_colors(text)
      text.gsub(/\e\[\d+(?:;\d+)*m/, '')
    end

    def build_html
      score = @results.dig(:security, :overall_score) || 0
      sc    = score >= 90 ? '#28a745' : score >= 70 ? '#ffc107' : '#dc3545'
      <<~HTML
        <!DOCTYPE html><html><head><title>Network Analyzer Report</title>
        <style>
          body{font-family:system-ui,sans-serif;margin:40px;background:#f5f5f5}
          .wrap{max-width:1100px;margin:0 auto;background:#fff;padding:30px;border-radius:8px;box-shadow:0 2px 8px rgba(0,0,0,.1)}
          h1{border-bottom:3px solid #{sc};padding-bottom:8px}
          .score{width:120px;height:120px;border-radius:50%;background:#{sc};display:flex;align-items:center;justify-content:center;color:#fff;font-size:40px;font-weight:700;margin:20px auto}
          table{width:100%;border-collapse:collapse;margin:12px 0}
          th,td{padding:10px;text-align:left;border-bottom:1px solid #dee2e6}
          th{background:#e9ecef}
          .critical{color:#dc3545;font-weight:700}.high{color:#fd7e14}.medium{color:#ffc107}.good{color:#28a745}
        </style></head><body><div class="wrap">
        <h1>🔒 Network Security Report</h1>
        <div style="text-align:center">
          <div class="score">#{score.round}</div>
          <p><strong>Grade: #{@results.dig(:security, :grade)}</strong> — Risk: #{@results.dig(:security, :risk_level)&.to_s&.upcase}</p>
          <p>Generated: #{Time.now}</p>
        </div>
        #{html_interface}#{html_ports}#{html_devices}
        </div></body></html>
      HTML
    end

    def html_interface
      i = @results[:interface]; return '' unless i
      "<div><h2>Interface</h2><table><tr><th>Property</th><th>Value</th></tr>" \
      "<tr><td>Name</td><td>#{i[:name]}</td></tr>" \
      "<tr><td>IP</td><td>#{i[:ipv4]}</td></tr>" \
      "<tr><td>Gateway</td><td>#{i[:gateway]}</td></tr>" \
      "</table></div>"
    end

    def html_ports
      open = @results.dig(:ports, :open_ports) || []; return '' if open.empty?
      rows = open.map { |p| "<tr><td>#{p[:port]}</td><td>#{p[:service]}</td><td class='#{p[:risk]}'>#{p[:risk]}</td></tr>" }.join
      "<div><h2>Open Ports</h2><table><tr><th>Port</th><th>Service</th><th>Risk</th></tr>#{rows}</table></div>"
    end

    def html_devices
      list = @results.dig(:devices, :devices) || []; return '' if list.empty?
      rows = list.first(20).map { |d| "<tr><td>#{d[:ip]}</td><td>#{d[:mac]}</td><td>#{d[:vendor]}</td><td>#{d[:hostname]}</td></tr>" }.join
      "<div><h2>Devices</h2><table><tr><th>IP</th><th>MAC</th><th>Vendor</th><th>Hostname</th></tr>#{rows}</table></div>"
    end
  end
end