require 'json'
require 'uri'

module NetworkAnalyzer
  # Findings / Vulnerabilities için salt-okunur birleştirici.
  # Yalnızca STATE içindeki GERÇEK motor çıktılarını toplar.
  # Hiçbir bulgu, CVE, kanıt veya önem derecesi eklenmez.
  module FindingAggregator
    SEVERITIES = %w[critical high medium low info].freeze
    RANK = { 'critical' => 5, 'high' => 4, 'medium' => 3, 'low' => 2, 'info' => 1 }.freeze

    SOURCE_ALIASES = {
      'vuln_scanner' => 'Yerel VulnScanner — gerçek ağ yanıtı',
      'nessus_local_scan' => 'Yerel Nessus-like tarama çıktısı',
      'auxiliary_vuln' => 'Metasploit yardımcı zafiyet taraması',
      'nmap_nse' => 'Gerçek nmap NSE çıktısı',
      'builtin_vuln_check' => 'Yerleşik gerçek protokol kontrolü',
      'builtin_script_probe' => 'Yerleşik gerçek script sondası',
      'deep_probe' => 'Derin sonda — yalnızca verified:true',
      'nuclei' => 'Gerçek nuclei binary çıktısı',
      'testssl.sh' => 'Gerçek testssl.sh binary çıktısı',
      'impact_verification' => 'Yetkili gerçek PoC kanıtı',
      'local_compliance_audit' => 'Yerel salt-okunur OS politika denetimi',
      'credentialed_patch_audit' => 'Gerçek credentialed paket/KB denetimi (SSH)',
      'nessus_import' => 'Nessus .nessus dosyası içe aktarma (canlı doğrulanmadı)',
      'shannon' => 'Shannon AI pentester harici ajan (SARIF)',
      'attack_base' => 'AttackBase — Vuln aktif doğrulama (zararsız, confirmed)'
    }.freeze

    def self.sources
      SOURCE_ALIASES.map { |id, desc| { id: id, description: desc } }
    end

    def self.status
      {
        local_aggregator: true,
        nessus_api: false,
        nessus_binary: false,
        simulated: false,
        dedup_key: 'target + port + CVE (varsa) + normalize_title',
        sources: sources,
        notes: [
          'Yalnızca gerçek motor çıktıları birleştirilir; boş sonuç boş kalır.',
          'Aynı bulgu birden fazla STATE kovasında görünse bile tek kayıt olarak gösterilir.',
          'CVE yalnızca gerçek çıktıda geçiyorsa taşınır; eksikse boş bırakılır.',
          'verified yalnızca kaynak açıkça doğrulama bildirdiyse true olur; sürüm aralığı eşleşmesi false kalır.',
          'Önem derecesi kaynakta yoksa info olarak işaretlenir; yorumlanmış kanıtlar ayrıca notla açıklanır.'
        ]
      }
    end

    def self.clean(value)
      value.to_s.strip.gsub(/\s+/, ' ')
    end

    def self.evidence_text(value, limit = 1200)
      text = case value
             when String then value.to_s
             when Hash, Array then (JSON.generate(value) rescue value.to_s)
             else value.to_s
             end
      text[0, limit]
    end

    def self.normalize_severity(value)
      sev = clean(value).downcase
      return sev if SEVERITIES.include?(sev)
      case sev
      when 'critical', 'crit' then 'critical'
      when 'high', 'important' then 'high'
      when 'medium', 'moderate' then 'medium'
      when 'low' then 'low'
      else 'info'
      end
    end

    def self.higher_severity(a, b)
      return b if RANK[normalize_severity(b)].to_i > RANK[normalize_severity(a)].to_i
      normalize_severity(a)
    end

    def self.cve_from(value)
      text = value.is_a?(String) ? value : evidence_text(value, 4000)
      text.to_s[/CVE-\d{4}-\d{4,}/i].to_s.upcase
    end

    def self.port_from(value)
      return value.to_i if value.to_i.between?(1, 65_535)
      text = value.to_s.strip
      return 0 if text.empty?
      begin
        uri = URI.parse(text)
        return uri.port.to_i if uri.respond_to?(:port) && uri.port.to_i.between?(1, 65_535)
      rescue
        # ham metin olabilir
      end
      match = text.match(/:(\d{1,5})(?:\/|$)/)
      match ? match[1].to_i : 0
    end

    def self.host_from(value)
      text = value.to_s.strip
      return '' if text.empty?
      begin
        uri = URI.parse(text)
        return uri.host.to_s if uri.respond_to?(:host) && !uri.host.to_s.empty?
      rescue
        # ham metin olabilir
      end
      text.split('/').first.to_s.split('?').first.to_s
    end

    def self.fingerprint(target, port, cve, title)
      key_title = clean(title).downcase
      if cve.to_s.empty?
        [clean(target).downcase, port.to_i, key_title].join('|')
      else
        [clean(target).downcase, port.to_i, cve.to_s.upcase].join('|')
      end
    end

    def self.blank_finding(attrs)
      {
        id: nil, title: clean(attrs[:title]), titles: [], target: clean(attrs[:target]),
        port: attrs[:port].to_i, service: nil, severity: normalize_severity(attrs[:severity]),
        category: attrs[:category].to_s, cve: nil, cvss_score: attrs[:cvss_score],
        description: nil, remediation: nil, evidence: nil, sources: [],
        verified: false, verification: nil, confidence: (attrs[:confidence] || 'unknown').to_s,
        observed_at: nil, note: nil
      }
    end

    def self.add(index, attrs)
      target = clean(attrs[:target])
      title  = clean(attrs[:title])
      return nil if target.empty? || title.empty?

      port = port_from(attrs[:port])
      cve  = (attrs[:cve] || attrs[:cve_id] || cve_from(attrs[:evidence]) || cve_from(title)).to_s.upcase
      key  = fingerprint(target, port, cve, title)
      finding = (index[key] ||= blank_finding(attrs.merge(port: port)))
      finding[:id] ||= key

      source = clean(attrs[:source]).to_s
      source = 'unknown' if source.empty?
      finding[:sources] << source unless finding[:sources].include?(source)
      finding[:titles] << title unless finding[:titles].include?(title)

      finding[:port] = port if finding[:port].to_i.zero? && port.positive?
      %i[service description remediation cvss_score verification observed_at note category confidence].each do |field|
        value = attrs[field]
        next if value.nil? || value.to_s.strip.empty?
        finding[field] = value.is_a?(String) ? clean(value) : value
      end
      finding[:cve] = cve unless cve.empty?
      finding[:severity] = higher_severity(finding[:severity], attrs[:severity])
      if finding[:evidence].to_s.empty? && !attrs[:evidence].nil?
        finding[:evidence] = evidence_text(attrs[:evidence])
      end
      finding[:verified] = true if attrs[:verified] == true
      if attrs[:verified_by].to_s == 'network-observation'
        finding[:verified] = true
        finding[:verification] ||= 'network-observation'
      end
      finding
    end

    def self.active?(result)
      return false unless result.is_a?(Hash)
      !%w[running cancelled queued].include?(result[:status].to_s.downcase)
    end

    def self.result_target(result)
      host_from(clean(result[:target] || result[:target_ip] || result[:host] || result[:ip]))
    end

    def self.from_scan_result(index, result, source:)
      return 0 unless active?(result)
      target = result_target(result)
      return 0 if target.empty?

      count = 0
      Array(result[:findings]).each do |f|
        next unless f.is_a?(Hash)
        add(index, f.merge(
          target: f[:target] || target,
          source: source,
          observed_at: f[:observed_at] || result[:scan_time] || result[:start_time] || result[:started_at]
        ))
        count += 1
      end
      count
    end

    def self.from_nmap(index, result)
      return 0 unless active?(result)
      target = result_target(result)
      return 0 if target.empty?

      real_binary = result[:method].to_s == 'real_nmap_binary' || result[:scan_type].to_s == 'nmap'
      vuln_source = real_binary ? 'nmap_nse' : 'builtin_vuln_check'
      count = 0

      Array(result[:vulnerabilities]).each do |f|
        next unless f.is_a?(Hash)
        add(index, f.merge(
          target: f[:target] || target,
          source: vuln_source,
          observed_at: result[:start_time] || result[:end_time]
        ))
        count += 1
      end

      # Yerleşik script sondaları yalnızca gerçek risk taşıyorsa bulguya dönüşür.
      # Bilgi amaçlı http-title/mysql-info gibi çıktılar zafiyet sayılmaz.
      (result[:scripts] || {}).each do |port_key, entries|
        next unless real_binary == false
        Array(entries).each do |entry|
          next unless entry.is_a?(Hash)
          risk = normalize_severity(entry[:risk] || entry['risk'])
          next if risk == 'info'
          evidence = entry[:evidence] || entry['evidence'] || entry[:output] || entry['output']
          add(index, {
            target: target,
            port: port_key,
            service: nil,
            title: entry[:name] || entry['name'] || 'Yerleşik script sondası',
            severity: risk,
            category: 'plugin_output',
            evidence: evidence,
            source: 'builtin_script_probe',
            verification: 'builtin_script_probe',
            verified: false,
            observed_at: result[:start_time]
          })
          count += 1
        end
      end
      count
    end

    def self.from_deep(index, result)
      return 0 unless result.is_a?(Hash) && result[:status].to_s == 'completed'
      target = result_target(result)
      return 0 if target.empty?

      count = 0
      (result[:results] || {}).each do |name, probe|
        next unless probe.is_a?(Hash) && probe[:verified] == true
        port = probe[:port] || result[:port]
        base = {
          target: target, port: port, source: 'deep_probe',
          verification: 'verified_probe', verified: true,
          observed_at: result[:end_time] || result[:started_at],
          category: 'verified_probe', evidence: probe
        }

        case name.to_s
        when 'http_methods'
          ev = probe[:evidence] || {}
          if ev[:trace_reflected] == true
            add(index, base.merge(
              title: 'HTTP TRACE yansıtılıyor',
              severity: 'medium',
              note: 'Gerçek TRACE yanıtı gövde içinde yansıdı; önem derecesi kanıt kuralından türetildi.'
            ))
            count += 1
          end
          dangerous = Array(probe[:methods]).map { |m| m.to_s.upcase } & %w[PUT DELETE PATCH]
          unless dangerous.empty?
            add(index, base.merge(
              title: 'HTTP OPTIONS tehlikeli yöntemler bildiriyor',
              severity: 'low',
              evidence: ev.merge(methods: dangerous),
              note: 'Yöntemler gerçek OPTIONS Allow başlığından okundu; hedefe yazma yapılmadı.'
            ))
            count += 1
          end
        when 'http_basic_defaults'
          Array(probe[:hits]).each do |hit|
            add(index, base.merge(
              title: "Varsayılan HTTP Basic kimlik bilgisi kabul edildi (#{hit[:username]})",
              severity: 'high',
              evidence: hit,
              note: 'Gerçek 2xx yanıtı alındı.'
            ))
            count += 1
          end
        when 'tls_enum'
          legacy = (probe[:protocols] || {}).select do |ver, info|
            %w[TLSv1.0 TLSv1.1].include?(ver.to_s) && info.is_a?(Hash) && info[:supported] == true
          end
          unless legacy.empty?
            add(index, base.merge(
              title: 'Eski TLS protokolü destekleniyor',
              severity: 'medium',
              evidence: legacy,
              note: 'Gerçek TLS el sıkışmalarıyla doğrulandı.'
            ))
            count += 1
          end
        when 'smb_signing'
          if probe[:signing_required] == false
            add(index, base.merge(
              title: 'SMB signing zorunlu değil',
              severity: 'medium',
              note: 'SMB1 Negotiate SecurityMode bitleri gerçek yanıttan okundu.'
            ))
            count += 1
          end
        when 'ftp_defaults'
          Array(probe[:hits]).each do |hit|
            add(index, base.merge(
              title: "Varsayılan FTP kimlik bilgisi kabul edildi (#{hit[:username]})",
              severity: 'high',
              evidence: hit,
              note: 'Gerçek 230 yanıtı alındı.'
            ))
            count += 1
          end
        end
      end
      count
    end

    def self.from_tools(index, result)
      return 0 unless active?(result)
      target = result_target(result)
      return 0 if target.empty?
      tool = result[:tool].to_s
      count = 0

      case tool
      when 'nuclei'
        Array(result[:findings]).each do |f|
          next unless f.is_a?(Hash)
          matched = f[:matched_at].to_s.empty? ? target : f[:matched_at].to_s
          add(index, {
            target: host_from(matched).empty? ? target : host_from(matched),
            port: port_from(f[:port] || matched),
            title: f[:name] || f[:template] || 'Nuclei template eşleşmesi',
            severity: f[:severity] || 'info',
            category: 'tool_finding',
            evidence: f[:evidence] || f[:curl],
            source: 'nuclei',
            verification: 'real_nuclei_match',
            verified: false,
            observed_at: result[:start_time] || result[:end_time],
            note: 'Gerçek nuclei çıktısı; PoC doğrulaması ayrıca yapılmadı.'
          })
          count += 1
        end
      when 'testssl.sh', 'testssl'
        rows = result[:findings]
        rows = rows.is_a?(Hash) ? (rows['findings'] || rows[:findings] || []) : rows
        Array(rows).each do |row|
          next unless row.is_a?(Hash)
          sev = row['severity'] || row[:severity]
          next unless SEVERITIES.include?(normalize_severity(sev))
          add(index, {
            target: target,
            port: port_from(row['port'] || row[:port] || result[:port]),
            title: row['id'] || row[:id] || row['finding'] || row[:finding] || 'testssl.sh bulgusu',
            severity: sev,
            category: 'tool_finding',
            evidence: row['finding'] || row[:finding] || row,
            source: 'testssl.sh',
            verification: 'real_testssl_output',
            verified: false,
            observed_at: result[:start_time] || result[:end_time]
          })
          count += 1
        end
      end
      count
    end

    def self.from_vuln_verifications(index, state)
      count = 0
      Array(state[:vuln_verifications]).each do |verification|
        next unless verification.is_a?(Hash)
        next unless verification[:status].to_s == 'completed'
        target = result_target(verification)
        next if target.empty?
        Array(verification[:findings]).each do |f|
          next unless f.is_a?(Hash)
          add(index, f.merge(
            target: f[:target] || target,
            source: f[:source] || 'attack_base',
            confidence: f[:confidence] || 'confirmed',
            verified: true,
            observed_at: f[:observed_at] || verification[:recorded_at]
          ))
          count += 1
        end
      end
      count
    end

    def self.from_impact(index, result)
      return 0 unless active?(result)
      return 0 unless result[:verified] == true && result[:simulated] != true
      target = result_target(result)
      return 0 if target.empty?

      poc = result[:poc_type].to_s
      severity = case poc
                 when 'file_disclosure' then 'critical'
                 when 'http_basic', 'default_credentials' then 'high'
                 else 'medium'
                 end
      add(index, {
        target: target,
        port: port_from(result[:port]),
        title: "Doğrulanmış etki: #{poc.empty? ? 'PoC' : poc}",
        severity: severity,
        category: 'verified_impact',
        evidence: result[:proof] || result[:artifacts],
        source: 'impact_verification',
        verification: 'real_poc_proof',
        verified: true,
        observed_at: result[:started_at] || result[:end_time],
        note: 'Yalnızca yetkili, yıkıcı olmayan gerçek istek/yanıt kanıtı.'
      })
      1
    end

    def self.snapshot(state)
      state ||= {}
      index = {}

      (state[:vuln_results] || {}).each_value { |r| from_scan_result(index, r, source: 'vuln_scanner') }
      Array(state[:vulnerabilities]).each { |r| from_scan_result(index, r, source: 'vuln_scanner') }
      (state[:nessus_tasks] || {}).each_value { |r| from_scan_result(index, r, source: 'nessus_local_scan') }
      (state[:nessus_imports] || {}).each_value { |r| from_scan_result(index, r, source: 'nessus_import') }
      (state[:shannon_tasks] || {}).each_value { |r| from_scan_result(index, r, source: 'shannon') }
      (state[:auxiliary_results] || {}).each_value do |r|
        next unless r.is_a?(Hash) && Array(r[:findings]).any?
        from_scan_result(index, r, source: 'auxiliary_vuln')
      end
      (state[:nmap_results] || {}).each_value { |r| from_nmap(index, r) }
      (state[:deep_results] || {}).each_value { |r| from_deep(index, r) }
      (state[:tool_results] || {}).each_value { |r| from_tools(index, r) }
      (state[:impact_results] || {}).each_value { |r| from_impact(index, r) }
      from_vuln_verifications(index, state)

      findings = index.values.sort_by do |f|
        [-RANK[f[:severity]].to_i, clean(f[:target]).downcase, f[:port].to_i, clean(f[:title]).downcase]
      end

      counts = SEVERITIES.each_with_object({}) { |s, h| h[s] = findings.count { |f| f[:severity] == s } }
      by_source = Hash.new(0)
      findings.each { |f| f[:sources].each { |s| by_source[s] += 1 } }

      {
        generated_at: Time.now.iso8601,
        total: findings.length,
        counts: counts.merge(
          verified: findings.count { |f| f[:verified] == true },
          cve_linked: findings.count { |f| !f[:cve].to_s.empty? }
        ),
        by_source: by_source.sort.to_h,
        findings: findings,
        simulated: false,
        source: 'local_finding_aggregator',
        note: 'Boş liste, gerçek bulgu olmadığı anlamına gelir; örnek kayıt eklenmez.'
      }
    end
  end
end
