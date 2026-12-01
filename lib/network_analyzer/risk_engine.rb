# lib/network_analyzer/risk_engine.rb
# Compliance Mapping + CVSS Risk Scoring + Remediation Tracker.
#
# Kurallar:
#  - CVSS skoru yalnızca gerçek bulgudaki cvss_score veya gerçek çevrimdışı
#    NVD feed'indeki kayıttan gelir. Severity etiketinden sayı üretilmez.
#  - Compliance tarafı "compliant / non-compliant" kararı VERMEZ. Yalnızca
#    gerçek kanıtın ilgili kontrolle ilişkisini gösterir; karar denetçiye aittir.
#  - Remediation durumu operatör tarafından yazılır; otomatik kapatma yoktur.

require 'json'
require 'time'
require 'fileutils'

module NetworkAnalyzer
  module RiskEngine
    TRACKER_FILE = ENV['NETANALYZER_REMEDIATION_FILE'] ||
                   File.expand_path('../../config/remediation_tracker.json', __dir__)

    VALID_STATUSES = %w[open in_progress verified closed risk_accepted].freeze
    @mutex = Mutex.new

    # Kategori -> kontrol eşlemesi. Kontrol kimlikleri gösterge amaçlıdır;
    # uyumluluk kararı bu motor tarafından verilmez.
    CATEGORY_CONTROL_MAP = {
      'cleartext' => [
        { framework: 'ISO 27001:2022', control: 'A.8.20', title: 'Networks security' },
        { framework: 'ISO 27001:2022', control: 'A.8.24', title: 'Use of cryptography' },
        { framework: 'NIST SP 800-53 Rev.5', control: 'SC-8', title: 'Transmission confidentiality and integrity' },
        { framework: 'PCI DSS v4.0', control: '4.2.1', title: 'Strong cryptography during transmission' },
        { framework: 'KVKK', control: 'm.12', title: 'Veri güvenliğine ilişkin yükümlülükler' },
        { framework: 'GDPR', control: 'Art.32', title: 'Security of processing' }
      ],
      'cryptography' => [
        { framework: 'ISO 27001:2022', control: 'A.8.24', title: 'Use of cryptography' },
        { framework: 'NIST SP 800-53 Rev.5', control: 'SC-12', title: 'Cryptographic key establishment and management' },
        { framework: 'PCI DSS v4.0', control: '4.2.1', title: 'Strong cryptography during transmission' },
        { framework: 'KVKK', control: 'm.12', title: 'Veri güvenliğine ilişkin yükümlülükler' },
        { framework: 'GDPR', control: 'Art.32', title: 'Security of processing' }
      ],
      'network_segmentation' => [
        { framework: 'ISO 27001:2022', control: 'A.8.20', title: 'Networks security' },
        { framework: 'ISO 27001:2022', control: 'A.8.22', title: 'Segregation of networks' },
        { framework: 'NIST SP 800-53 Rev.5', control: 'SC-7', title: 'Boundary protection' },
        { framework: 'PCI DSS v4.0', control: '1.4', title: 'Network security controls' },
        { framework: 'KVKK', control: 'm.12', title: 'Veri güvenliğine ilişkin yükümlülükler' },
        { framework: 'GDPR', control: 'Art.32', title: 'Security of processing' }
      ],
      'vulnerability' => [
        { framework: 'ISO 27001:2022', control: 'A.8.8', title: 'Management of technical vulnerabilities' },
        { framework: 'ISO 27001:2022', control: 'A.8.19', title: 'Installation of software on operational systems' },
        { framework: 'NIST SP 800-53 Rev.5', control: 'SI-2', title: 'Flaw remediation' },
        { framework: 'PCI DSS v4.0', control: '6.3.3', title: 'Patch security vulnerabilities' },
        { framework: 'KVKK', control: 'm.12', title: 'Veri güvenliğine ilişkin yükümlülükler' },
        { framework: 'GDPR', control: 'Art.32', title: 'Security of processing' }
      ],
      'hardening' => [
        { framework: 'ISO 27001:2022', control: 'A.8.9', title: 'Configuration management' },
        { framework: 'ISO 27001:2022', control: 'A.8.21', title: 'Security of network services' },
        { framework: 'NIST SP 800-53 Rev.5', control: 'CM-6', title: 'Configuration settings' },
        { framework: 'PCI DSS v4.0', control: '2.2', title: 'Secure configuration standards' },
        { framework: 'KVKK', control: 'm.12', title: 'Veri güvenliğine ilişkin yükümlülükler' },
        { framework: 'GDPR', control: 'Art.32', title: 'Security of processing' }
      ],
      'authentication' => [
        { framework: 'ISO 27001:2022', control: 'A.5.17', title: 'Authentication information' },
        { framework: 'ISO 27001:2022', control: 'A.8.5', title: 'Secure authentication' },
        { framework: 'NIST SP 800-53 Rev.5', control: 'AC-2', title: 'Account management' },
        { framework: 'PCI DSS v4.0', control: '8.3', title: 'Authenticate access to system components' },
        { framework: 'KVKK', control: 'm.12', title: 'Veri güvenliğine ilişkin yükümlülükler' },
        { framework: 'GDPR', control: 'Art.32', title: 'Security of processing' }
      ],
      'monitoring' => [
        { framework: 'ISO 27001:2022', control: 'A.8.16', title: 'Monitoring activities' },
        { framework: 'ISO 27001:2022', control: 'A.8.34', title: 'Protection of information systems during audit testing' },
        { framework: 'NIST SP 800-53 Rev.5', control: 'SI-4', title: 'Information system monitoring' },
        { framework: 'PCI DSS v4.0', control: '11.3', title: 'Test security of systems and networks regularly' },
        { framework: 'KVKK', control: 'm.12', title: 'Veri güvenliğine ilişkin yükümlülükler' },
        { framework: 'GDPR', control: 'Art.32', title: 'Security of processing' }
      ]
    }.freeze

    DEFAULT_GROUP = 'hardening'.freeze

    KEYWORDS = [
      ['authentication', /default credential|basic credential|weak credential|varsayılan kimlik|kimlik bilgisi|credentials|authentication/i],
      ['cryptography',    /tls|ssl|certificate|sertifika|cipher|hsts|kripto/i],
      ['cleartext',       /telnet|cleartext|plaintext|ftp\b|açık metin/i],
      ['network_segmentation', /expos|database|port|admin interface|segment|maruz/i],
      ['vulnerability',  /outdated|cve|heartbleed|version|known vulnerab|güncel olmayan|zafiyet/i],
      ['monitoring',     /verified|impact|poc|trace yans|log|izleme/i],
      ['hardening',      /hardening|misconfiguration|header|smb signing|banner|directory|yapılandırma/i]
    ].freeze

    class << self
      # findings: FindingAggregator.snapshot(STATE)[:findings]
      def analyze(findings)
        rows = Array(findings).select { |f| f.is_a?(Hash) }
        cve_status = cve_feed_status
        tracker = load_tracker
        now = Time.now.iso8601

        enriched = rows.map do |f|
          score = cvss_for(f, cve_status)
          group = category_group(f)
          controls = CATEGORY_CONTROL_MAP.fetch(group, CATEGORY_CONTROL_MAP[DEFAULT_GROUP])
          key = f[:id].to_s
          rem = tracker['items'][key]

          build_finding(f, score, group, controls, rem)
        end

        by_framework = group_controls(enriched)
        summary = build_summary(enriched, tracker, cve_status)

        sanitize(
          status: 'completed',
          simulated: false,
          generated_at: now,
          decision_policy: {
            compliance_verdict: 'not_issued',
            note: "Bu motor uyumluluk kararı vermez. Yalnızca gerçek kanıtı kontrolle ilişkilendirir; 'compliant' ifadesi üretilmez."
          },
          cvss: {
            feed: cve_status,
            policy: 'Gerçek bulgudaki cvss_score veya gerçek NVD kaydı kullanılır; severity etiketinden sayı üretilmez.',
            scored_count: summary[:scored_count],
            unscored_count: summary[:unscored_count]
          },
          summary: summary,
          frameworks: by_framework,
          findings: enriched,
          remediation_tracker: tracker_summary(tracker),
          note: 'Boş lista gerçek bulgu olmadığı anlamına gelir; örnek bulgu/CVSS/kontrol eklenmez.'
        )
      rescue => e
        sanitize(
          status: 'error', reason: e.class.to_s, simulated: false,
          error: safe_text(e.message, 240), generated_at: Time.now.iso8601
        )
      end

      def tracker_status
        tracker = load_tracker
        sanitize(tracker_summary(tracker).merge(
          status: 'available',
          simulated: false,
          path: TRACKER_FILE,
          available: File.file?(TRACKER_FILE),
          note: 'Tracker yerel JSON dosyasıdır; otomatik kapatma yapılmaz.'
        ))
      end

      # known_ids: o anki gerçek bulgulardan gelen ID listesi.
      def update_remediation(id:, status:, note: nil, operator: nil, known_ids: [])
        fid = safe_text(id, 256).strip
        st  = safe_text(status, 32).strip.downcase
        return error_result('empty_finding_id') if fid.empty?
        return error_result('invalid_status', valid: VALID_STATUSES) unless VALID_STATUSES.include?(st)

        now = Time.now.iso8601
        result = @mutex.synchronize do
          tracker = load_tracker(locked: true)
          existing = tracker['items'][fid]
          known = Array(known_ids).map { |x| safe_text(x, 256) }
          if existing.nil? && !known.include?(fid)
            return error_result('unknown_finding', id: fid)
          end

          created = existing ? existing['created_at'].to_s : now
          tracker['items'][fid] = {
            'status' => st,
            'note' => safe_text(note, 1200),
            'operator' => safe_text(operator.to_s.empty? ? 'ANONYMOUS' : operator, 128),
            'created_at' => created,
            'updated_at' => now
          }
          tracker['updated_at'] = now
          write_tracker(tracker, locked: true)
          { ok: true, id: fid, status: st, note: safe_text(note, 1200), operator: safe_text(operator.to_s.empty? ? 'ANONYMOUS' : operator, 128), updated_at: now }
        end
        sanitize(result)
      rescue => e
        error_result(e.class.to_s, message: safe_text(e.message, 200))
      end

      private

      def error_result(reason, extra = {})
        { ok: false, status: 'error', reason: reason, simulated: false }.merge(extra)
      end

      def cve_feed_status
        return { available: false, reason: 'cve_engine_unavailable' } unless defined?(NetworkAnalyzer::CveEngine)
        NetworkAnalyzer::CveEngine.status
      rescue => e
        { available: false, reason: "status_error: #{safe_text(e.message, 100)}" }
      end

      def cvss_for(finding, cve_status)
        raw = finding[:cvss_score] || finding['cvss_score']
        if raw.is_a?(Numeric) || raw.to_s.match?(/\A\d+(\.\d+)?\z/)
          {
            score: raw.to_f,
            vector: safe_text(finding[:cvss_vector] || finding['cvss_vector'], 256),
            source: 'real_finding',
            status: 'from_finding',
            verified: finding[:verified] == true
          }
        else
          cve = safe_text(finding[:cve] || finding['cve'], 32).strip.upcase
          if cve.empty?
            { score: nil, vector: nil, source: nil, status: 'not_evaluated', verified: false }
          else
            hit = defined?(NetworkAnalyzer::CveEngine) ? NetworkAnalyzer::CveEngine.lookup(cve) : nil
            if hit && hit[:cvss_score].is_a?(Numeric)
              {
                score: hit[:cvss_score].to_f,
                vector: safe_text(hit[:cvss_vector], 256),
                source: 'offline_nvd_feed',
                status: 'from_feed',
                verified: false
              }
            else
              {
                score: nil, vector: nil, source: nil,
                status: cve_status[:available] ? 'cve_not_in_feed' : 'feed_unavailable',
                verified: false
              }
            end
          end
        end
      rescue
        { score: nil, vector: nil, source: nil, status: 'scoring_error', verified: false }
      end

      def category_group(finding)
        text = [finding[:category], finding[:title], finding[:service]].compact.join(' ').to_s
        KEYWORDS.each do |group, pattern|
          return group if text.match?(pattern)
        end
        DEFAULT_GROUP
      end

      def build_finding(finding, score, group, controls, remediation)
        sev = safe_text(finding[:severity] || 'info', 32).downcase
        {
          id: safe_text(finding[:id], 256),
          title: safe_text(finding[:title], 320),
          target: safe_text(finding[:target], 128),
          port: finding[:port].to_i,
          reported_severity: sev,
          cve: safe_text(finding[:cve], 32).upcase,
          cvss: score,
          evidence: safe_text(finding[:evidence], 1200),
          sources: Array(finding[:sources]).map { |s| safe_text(s, 64) },
          verified: finding[:verified] == true,
          control_group: group,
          control_refs: controls.map { |c| "#{c[:framework]} #{c[:control]}" },
          remediation: remediation ? {
            status: safe_text(remediation['status'], 32),
            note: safe_text(remediation['note'], 1200),
            operator: safe_text(remediation['operator'], 128),
            updated_at: safe_text(remediation['updated_at'], 64)
          } : { status: 'not_tracked', note: nil, operator: nil, updated_at: nil }
        }
      end

      def group_controls(enriched)
        grouped = {}
        enriched.each do |f|
          group = f[:control_group]
          refs = CATEGORY_CONTROL_MAP.fetch(group, CATEGORY_CONTROL_MAP[DEFAULT_GROUP])
          refs.each do |ref|
            key = "#{ref[:framework]}|#{ref[:control]}"
            slot = (grouped[key] ||= {
              framework: ref[:framework], control_id: ref[:control], title: ref[:title],
              status: 'evidence_linked', evidence_count: 0, evidence: [],
              note: "Bu kontrolle ilişkili gerçek kanıt var; uyumluluk kararı denetçiye aittir."
            })
            slot[:evidence_count] += 1
            slot[:evidence] << {
              finding_id: f[:id], target: f[:target], port: f[:port],
              severity: f[:reported_severity], cvss_score: f[:cvss][:score]
            } if slot[:evidence].length < 50
          end
        end

        frameworks = grouped.values.group_by { |c| c[:framework] }
        all_refs = CATEGORY_CONTROL_MAP.values.flatten.uniq
        frameworks.map do |name, controls|
          {
            framework: name,
            status: 'evidence_linked_only',
            controls: controls.sort_by { |c| -c[:evidence_count] },
            controls_without_evidence: (all_refs.select { |r| r[:framework] == name } - controls.map { |c| { framework: c[:framework], control: c[:control_id], title: c[:title] } })
                                       .map { |r| { framework: r[:framework], control_id: r[:control], title: r[:title], status: 'not_evaluated' } },
            note: "Kanıtı olmayan kontroller 'pass' olarak işaretlenmez; not_evaluated kalır."
          }
        end.sort_by { |f| f[:framework].to_s }
      end

      def build_summary(enriched, tracker, cve_status)
        scored = enriched.map { |f| f[:cvss][:score] }.compact
        sev_counts = %w[critical high medium low info].each_with_object({}) do |s, h|
          h[s] = enriched.count { |f| f[:reported_severity] == s }
        end
        rem_counts = VALID_STATUSES.each_with_object({}) do |s, h|
          h[s] = enriched.count { |f| f[:remediation][:status] == s }
        end
        rem_counts['not_tracked'] = enriched.count { |f| f[:remediation][:status] == 'not_tracked' }

        {
          findings_total: enriched.length,
          scored_count: scored.length,
          unscored_count: enriched.length - scored.length,
          max_cvss: scored.max,
          average_cvss: scored.empty? ? nil : (scored.sum / scored.length).round(2),
          severity_counts: sev_counts,
          remediation_counts: rem_counts,
          cve_feed_available: cve_status[:available] == true,
          top_risks: enriched.select { |f| f[:cvss][:score] }
                             .sort_by { |f| -f[:cvss][:score] }
                             .first(10)
                             .map { |f| { id: f[:id], title: f[:title], target: f[:target], cvss_score: f[:cvss][:score], remediation: f[:remediation][:status] } }
        }
      end

      def tracker_summary(tracker)
        items = tracker['items'] || {}
        counts = VALID_STATUSES.each_with_object({}) { |s, h| h[s] = items.values.count { |i| i['status'] == s } }
        {
          total_tracked: items.length,
          status_counts: counts,
          updated_at: tracker['updated_at'].to_s,
          version: tracker['version'].to_i,
          note: 'Durumlar operatör tarafından yazılır; motor bulguları otomatik kapatmaz.'
        }
      end

      def load_tracker(locked: false)
        return @tracker if locked && @tracker
        data = { 'version' => 1, 'updated_at' => Time.now.iso8601, 'items' => {} }
        if File.file?(TRACKER_FILE)
          parsed = JSON.parse(File.read(TRACKER_FILE)) rescue nil
          if parsed.is_a?(Hash) && parsed['items'].is_a?(Hash)
            data = parsed
            data['version'] ||= 1
            data['items'] ||= {}
          end
        end
        @tracker = data if locked
        data
      rescue
        { 'version' => 1, 'updated_at' => Time.now.iso8601, 'items' => {} }
      end

      def write_tracker(tracker, locked: false)
        @tracker = tracker if locked
        dir = File.dirname(TRACKER_FILE)
        FileUtils.mkdir_p(dir)
        tmp = File.join(dir, ".remediation_#{Process.pid}_#{rand(1_000_000)}.tmp")
        File.write(tmp, JSON.pretty_generate(tracker))
        FileUtils.mv(tmp, TRACKER_FILE, force: true)
      end

      def safe_text(value, max = 256)
        s = value.to_s.dup
        begin
          s = s.encode(Encoding::UTF_8, invalid: :replace, undef: :replace, replace: '?')
        rescue
          s = s.force_encoding(Encoding::UTF_8).scrub('?')
        end
        s[0, max]
      end

      def sanitize(obj)
        case obj
        when Hash
          obj.each_with_object({}) { |(k, v), h| h[sanitize(k)] = sanitize(v) }
        when Array
          obj.map { |v| sanitize(v) }
        when String
          safe_text(obj, 4096)
        else
          obj
        end
      end
    end
  end
end
