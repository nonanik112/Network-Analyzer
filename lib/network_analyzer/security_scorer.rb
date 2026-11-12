# lib/network_analyzer/security_scorer.rb

module NetworkAnalyzer
  class SecurityScorer
    def self.calculate(results)
      new(results).calculate_score
    end

    def initialize(results)
      @results = results
    end

    def calculate_score
      cats = {
        wireless:    analyze_wireless,
        transport:   analyze_transport,
        application: analyze_application,
        network:     analyze_network,
        exposure:    analyze_exposure,
        privacy:     analyze_privacy
      }

      total = calculate_total(cats)
      risk  = determine_risk_level(total, cats)

      {
        overall_score:   total.round(1),
        max_score:       100,
        risk_level:      risk,
        grade:           score_to_grade(total),
        categories:      cats.transform_values { |v| v.reject { |k, _| k == :findings } },
        findings:        cats.values.flat_map { |v| v[:findings] },
        recommendations: generate_recommendations(cats),
        attack_surface:  attack_surface
      }
    end

    private

    def analyze_wireless
      r     = { score: 0, max: 20, label: 'Wireless', findings: [] }
      iface = @results[:interface]
      return r unless iface

      enc = iface[:encryption]
      if enc
        case enc
        when /WPA3/ then r[:score] += 15; r[:findings] << pass('WPA3 encryption')
        when /WPA2/ then r[:score] += 10; r[:findings] << warn('WPA2 (upgrade to WPA3 recommended)', :low)
        when /WPA/  then r[:score] -= 20; r[:findings] << fail!('WPA is obsolete', :critical)
        else             r[:score] -= 30; r[:findings] << fail!("Weak/no encryption: #{enc}", :critical)
        end
      else
        r[:score] += 15; r[:findings] << pass('Wired connection (inherently more secure)')
      end
      r
    end

    def analyze_transport
      r    = { score: 0, max: 25, label: 'Transport/TLS', findings: [] }
      http = @results[:http_tests]
      return r unless http

      tls = http[:tls_version].to_s
      case tls
      when /TLSv?1\.3/ then r[:score] += 10; r[:findings] << pass("TLS 1.3 (latest)")
      when /TLSv?1\.2/ then r[:score] +=  5; r[:findings] << warn('TLS 1.2 — consider 1.3', :low)
      when /TLSv?1\.1/ then r[:score] -= 10; r[:findings] << fail!('TLS 1.1 is deprecated', :high)
      when /TLSv?1\.0/ then r[:score] -= 15; r[:findings] << fail!('TLS 1.0 is obsolete', :high)
      when /SSL/       then r[:score] -= 30; r[:findings] << fail!('SSL is broken!', :critical)
      end

      cert = http[:certificate]
      if cert
        if cert[:valid] && !cert[:expired]
          r[:score] += 5; r[:findings] << pass("Valid cert (#{cert[:expires_in]} days left)")
          if cert[:expires_in].to_i < 30
            r[:score] -= 5; r[:findings] << warn("Certificate expires in #{cert[:expires_in]} days", :medium)
          end
        else
          r[:score] -= 20; r[:findings] << fail!('Invalid or expired certificate', :critical)
        end
      end
      r
    end

    def analyze_application
      r   = { score: 0, max: 20, label: 'Application', findings: [] }
      dns = @results[:dns]

      if dns
        if dns[:dnssec_support]&.any? { |_, v| v.is_a?(Hash) && v[:has_dnskey] }
          r[:score] += 10; r[:findings] << pass('DNSSEC records detected')
        else
          r[:findings] << warn('DNSSEC not detected', :low)
        end

        ok = dns[:tests]&.count { |t| t[:result][:reachable] } || 0
        if ok > 0
          r[:score] += 5; r[:findings] << pass("#{ok} DNS servers reachable")
        else
          r[:score] -= 10; r[:findings] << fail!('No DNS servers reachable', :high)
        end
      end

      http = @results[:http_tests]
      if http&.dig(:http_redirect, :redirects_to_https)
        r[:score] += 5; r[:findings] << pass('HTTP redirects to HTTPS')
      else
        r[:score] -= 5; r[:findings] << warn('No HTTP→HTTPS redirect', :medium)
      end
      r
    end

    def analyze_network
      r     = { score: 0, max: 20, label: 'Network', findings: [] }
      ports = @results[:ports]
      return r unless ports

      open = (ports[:open_ports] || []).size
      case open
      when 0     then r[:score] += 15; r[:findings] << pass('No open ports (firewall active)')
      when 1..5  then r[:score] += 10; r[:findings] << warn("#{open} open ports", :low)
      when 6..15 then r[:score] +=  0; r[:findings] << warn("#{open} open ports — review needed", :medium)
      else            r[:score] -= 10; r[:findings] << fail!("#{open} open ports — large attack surface", :high)
      end

      filtered = ports[:filtered_count].to_i
      if filtered > 0
        r[:score] += 5; r[:findings] << pass("#{filtered} ports filtered (firewall dropping)")
      end
      r
    end

    def analyze_exposure
      r     = { score: 0, max: 20, label: 'Exposure', findings: [] }
      ports = @results[:ports]
      return r unless ports

      nums = (ports[:open_ports] || []).map { |p| p[:port] }

      { 23 => 'Telnet', 21 => 'FTP', 5900 => 'VNC' }.each do |num, name|
        if nums.include?(num)
          r[:score] -= 15
          r[:findings] << fail!("#{name} (#{num}) open — plaintext", :critical)
        end
      end

      db = nums & [3306, 5432, 1433, 27017, 6379, 9200]
      if db.any?
        r[:score] -= 20
        r[:findings] << fail!("Databases exposed: ports #{db.join(', ')}", :critical)
      end

      admin = nums & [3389, 8080, 8443]
      if admin.any?
        r[:score] -= 5
        r[:findings] << warn("Admin interfaces open: #{admin.join(', ')}", :high)
      end

      r[:score] = [r[:score], -20].max
      r
    end

    def analyze_privacy
      r   = { score: 0, max: 15, label: 'Privacy', findings: [] }
      dns = @results[:dns]

      if dns
        leak = dns[:leak_test]
        if leak&.dig(:risks)&.any?
          r[:score] -= 15
          r[:findings] << fail!("DNS leak: #{leak[:risks].first}", :high)
        else
          r[:score] += 10
          r[:findings] << pass('No DNS leak detected')
        end
      end
      r
    end

    # ─── Helpers ──────────────────────────────────────────
    def pass(msg)       = { type: :positive, message: msg, severity: :info }
    def warn(msg, sev)  = { type: :warning,  message: msg, severity: sev }
    def fail!(msg, sev) = { type: :critical, message: msg, severity: sev }

    def calculate_total(cats)
      base = 100
      cats.each do |cat, d|
        w     = { exposure: 1.5, transport: 1.3, wireless: 1.2 }[cat] || 1.0
        base += d[:score] * w
      end
      [[base, 0].max, 100].min
    end

    def determine_risk_level(score, cats)
      crits = cats.values.flat_map { |v| v[:findings] }.count { |f| f[:severity] == :critical }
      if    score >= 90 && crits == 0 then :low
      elsif score >= 70 && crits <= 2 then :medium
      elsif score >= 50               then :high
      else                                 :critical
      end
    end

    def score_to_grade(score)
      case score
      when 95..100 then 'A+'
      when 90...95 then 'A'
      when 85...90 then 'B+'
      when 80...85 then 'B'
      when 75...80 then 'C+'
      when 70...75 then 'C'
      when 60...70 then 'D'
      else 'F'
      end
    end

    def generate_recommendations(cats)
      cats.values
          .flat_map { |v| v[:findings] }
          .select   { |f| %i[critical high].include?(f[:severity]) }
          .map      { |f| { priority: f[:severity], issue: f[:message], action: 'Review and remediate' } }
          .sort_by  { |r| r[:priority] == :critical ? 0 : 1 }
    end

    def attack_surface
      {
        open_ports:    @results.dig(:ports, :open_ports)&.size || 0,
        services:      @results.dig(:ports, :open_ports)&.map { |p| p[:service] } || [],
        total_devices: @results.dig(:devices, :stats, :total_found) || 0
      }
    end
  end
end