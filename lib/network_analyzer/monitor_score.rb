# lib/network_analyzer/monitor_score.rb
# Monitor Security Score / threat_score hesabı için saf (yan etkisiz) yardımcı.
# - confidence: confirmed  -> mevcut tam ağırlık
# - confidence: potential  -> aynı severity ağırlığının %25'i
# - confidence alanı yoksa fail-closed olarak potential kabul edilir.
module NetworkAnalyzer
  module MonitorScore
    VULN_SEVERITY_WEIGHTS = {
      'critical' => 40,
      'high' => 22,
      'medium' => 10,
      'low' => 4,
      'info' => 1
    }.freeze

    POTENTIAL_FACTOR = 0.25

    module_function

    def confidence_for(finding)
      raw = finding.is_a?(Hash) ? (finding[:confidence] || finding['confidence']) : nil
      raw.to_s.strip.downcase == 'confirmed' ? 'confirmed' : 'potential'
    end

    def finding_penalty(finding)
      f = finding.is_a?(Hash) ? finding : {}
      severity = (f[:severity] || f['severity'] || 'info').to_s.strip.downcase
      base = VULN_SEVERITY_WEIGHTS.fetch(severity, 1)
      factor = confidence_for(f) == 'confirmed' ? 1.0 : POTENTIAL_FACTOR
      (base * factor).round(2)
    end

    def field(hash, key)
      hash.key?(key) ? hash[key] : hash[key.to_s]
    end

    def normalized_port(finding)
      f = finding.is_a?(Hash) ? finding : {}
      raw = field(f, :port)
      return nil if raw.nil? || raw.to_s.strip.empty?
      value = raw.to_s.strip
      value.match?(/\A\d+\z/) ? value.to_i : value.downcase
    end

    # Aynı specific kontrol/CVE kimliğini döndürür. Port/severity eşleşmesi
    # tek başına yeterli değildir; aksi halde aynı porttaki farklı bulgular
    # birbirine karıştırılır. Kimlik yoksa nil döner (fail-closed: eşleştirme
    # yapılmaz, ayrı bulgu olarak kalır).
    def control_identity(finding)
      f = finding.is_a?(Hash) ? finding : {}
      cve = field(f, :cve_id)
      cve = field(f, :cve) if cve.to_s.strip.empty?
      cve_key = cve.to_s.strip.upcase
      return "cve:#{cve_key}" unless cve_key.empty?

      control = field(f, :control)
      control = field(f, :check_id) if control.to_s.strip.empty?
      control = field(f, :control_id) if control.to_s.strip.empty?
      control_key = control.to_s.strip.downcase.gsub(/\s+/, '_')
      return "control:#{control_key}" unless control_key.empty?

      nil
    end

    def finding_identity(finding)
      identity = control_identity(finding)
      return nil unless identity
      "#{normalized_port(finding)}\u0001#{identity}"
    end

    # Belirli bir hedef için completed durumdaki vuln_verifications
    # kayıtlarından yalnızca confidence: confirmed bulguları seçer.
    # Aynı hedef/port/kontrol kimliği (veya kimlik yoksa başlık/severity/
    # doğrulama) için tekrar eden kayıtlar ikinci kez sayılmaz.
    def confirmed_findings_for(target, verifications)
      target_key = target.to_s.strip.downcase
      return [] if target_key.empty?

      seen = {}
      found = []
      Array(verifications).each do |record|
        next unless record.is_a?(Hash)
        next unless field(record, :status).to_s == 'completed'
        rec_target = field(record, :target).to_s.strip.downcase
        next unless rec_target == target_key

        Array(field(record, :findings)).each do |f|
          next unless f.is_a?(Hash)
          next unless field(f, :confidence).to_s.strip.downcase == 'confirmed'

          identity = finding_identity(f)
          key = if identity
                  identity
                else
                  [normalized_port(f), field(f, :title).to_s.strip.downcase,
                   field(f, :severity).to_s.strip.downcase].join("\u0001")
                end
          next if seen[key]
          seen[key] = true

          copy = f.dup
          copy[:target] = target if field(copy, :target).to_s.strip.empty?
          copy[:confidence] = 'confirmed'
          found << copy
        end
      end
      found
    end

    # Pasif/potansiyel bulguları aktif confirmed bulgularla birleştirir.
    # Aynı hedef/port ve aynı spesifik kontrol/CVE kimliğine sahip potential
    # kayıt confirmed ile DEĞİŞTİRİLİR (toplanmaz). Aynı port/severity olsa
    # bile farklı kontrol/CVE bulgusu ayrı kalır ve ayrı ayrı cezalandırılır.
    def merge_confirmed_findings(findings, confirmed_findings)
      list = Array(findings).select { |f| f.is_a?(Hash) }.dup
      Array(confirmed_findings).each do |confirmed|
        next unless confirmed.is_a?(Hash)
        next unless confidence_for(confirmed) == 'confirmed'

        identity = finding_identity(confirmed)
        port = normalized_port(confirmed)
        replaced = false
        already_confirmed = false
        if identity
          list.each_with_index do |existing, idx|
            next unless existing.is_a?(Hash)
            next unless control_identity(existing) == control_identity(confirmed)
            next unless normalized_port(existing) == port

            if confidence_for(existing) == 'confirmed'
              already_confirmed = true
            else
              list[idx] = confirmed
              replaced = true
            end
            break
          end
        end
        next if replaced || already_confirmed
        list << confirmed
      end
      list
    end

    GRADE_ORDER = %w[A B C D F].freeze

    def numeric_grade_for(score)
      return 'A' if score >= 90
      return 'B' if score >= 75
      return 'C' if score >= 60
      return 'D' if score >= 40
      'F'
    end

    # Confirmed bulguların grade tavanı:
    # - confirmed critical/high -> en fazla C
    # - confirmed medium       -> en fazla B
    # - confirmed low/info veya confirmed yok -> tavan yok
    def confirmed_severities_for(findings)
      Array(findings).select do |f|
        f.is_a?(Hash) && confidence_for(f) == 'confirmed'
      end.map do |f|
        (f[:severity] || f['severity'] || 'info').to_s.strip.downcase
      end
    end

    def grade_cap_for(findings)
      severities = confirmed_severities_for(findings)
      return 'C' if (severities & %w[critical high]).any?
      return 'B' if severities.include?('medium')
      nil
    end

    def grade_cap_reason_for(findings)
      severities = confirmed_severities_for(findings)
      triggers = %w[critical high].select { |s| severities.include?(s) }
      return "confirmed-#{triggers.join('/')}" unless triggers.empty?
      return 'confirmed-medium' if severities.include?('medium')
      nil
    end

    # Tavan sayısal grade'i iyileştirmez; yalnızca daha iyi bir grade'i
    # tavan seviyesine düşürür (ör. sayısal D + tavan C -> D kalır).
    def grade_for(score, findings = nil)
      numeric = numeric_grade_for(score)
      cap = grade_cap_for(findings)
      return numeric unless cap
      [numeric, cap].max_by { |g| GRADE_ORDER.index(g) || GRADE_ORDER.length }
    end

    def vulnerability_summary(findings)
      list = Array(findings).select { |f| f.is_a?(Hash) }
      counts = { 'critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0, 'info' => 0 }
      list.each do |f|
        sev = (f[:severity] || f['severity'] || 'info').to_s.strip.downcase
        counts[sev] = (counts[sev] || 0) + 1
      end
      confirmed_count = list.count { |f| confidence_for(f) == 'confirmed' }
      penalty = list.sum { |f| finding_penalty(f) }.round(2)
      score = [(100.0 - penalty).round(2), 0.0].max
      threat = [(100.0 - score).round(2), 0.0].max
      {
        counts: counts,
        total: list.length,
        confirmed_count: confirmed_count,
        potential_count: list.length - confirmed_count,
        penalty: penalty,
        score: score,
        threat_score: threat,
        grade: grade_for(score, list),
        numeric_grade: numeric_grade_for(score),
        grade_cap: grade_cap_for(list),
        grade_cap_reason: grade_cap_reason_for(list)
      }
    end
  end
end
