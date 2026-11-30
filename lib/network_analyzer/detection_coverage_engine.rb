# lib/network_analyzer/detection_coverage_engine.rb
# Detection Coverage / Gap / MTTD-MTTR.
#
# Kurallar:
#   - Katalog yalnızca gerçek Sigma kural dosyaları ve gerçek tatbikat senaryolarıdır.
#   - Gözlenen tespitler yalnızca gerçek Sigma eşleşmeleri, gerçek hakem kararları
#     veya operatörün açıkça doğruladığı olay kayıtlarıdır.
#   - Zaman metrikleri (MTTD/MTTR) yalnızca doğrulanmış, gerçek zaman damgalı
#     vaka kayıtlarından hesaplanır. Geriye dönük log analizi MTTD sayılmaz.
#   - Kayıt/feed yoksa 0 veya "uyumlu" denmez; unavailable / not_evaluated döner.
#   - MITRE ID'leri yalnızca resmi çevrimdışı STIX feed'inden doğrulanır.

require 'json'
require 'yaml'
require 'time'
require 'digest'
require 'securerandom'
require 'fileutils'

module NetworkAnalyzer
  module DetectionCoverageEngine
    ROOT = File.expand_path('../..', __dir__)
    CASES_FILE = ENV['NETANALYZER_DETECTION_CASES'] || File.join(ROOT, 'config', 'detection_cases.json')
    DETECTION_LOG = ENV['NETANALYZER_DETECTION_LOG'] || File.join(ROOT, 'log', 'detection_events.jsonl')
    SIGMA_DIR = ENV['NETANALYZER_SIGMA_DIR'] || File.join(ROOT, 'config', 'sigma_rules')
    SCENARIO_FILE = ENV['NETANALYZER_SCENARIO_FILE'] || File.join(ROOT, 'config', 'exercise_scenarios.json')
    EXERCISE_FILE = ENV['NETANALYZER_EXERCISE_FILE'] || File.join(ROOT, 'config', 'exercise_state.json')
    AUDIT_LOG = ENV['NETANALYZER_AUDIT_FILE'] || File.join(ROOT, 'log', 'authorized_actions.jsonl')
    MITRE_FEED = if defined?(NetworkAnalyzer::MitreEngine::FEED_PATH)
                   NetworkAnalyzer::MitreEngine::FEED_PATH
                 else
                   ENV['NETANALYZER_MITRE_FEED'] || File.join(ROOT, 'config', 'mitre_attack.json')
                 end
    MAX_CASES = 500
    MAX_OBSERVATIONS = 2000

    @mutex = Mutex.new

    class << self
      def status
        sanitize(
          status: 'available',
          simulated: false,
          cases_file: CASES_FILE,
          cases_available: File.file?(CASES_FILE),
          cases_count: read_cases.length,
          detection_log: DETECTION_LOG,
          detection_log_available: File.file?(DETECTION_LOG),
          observations_count: read_observations.length,
          sigma_rules: sigma_files.length,
          scenario_file: SCENARIO_FILE,
          mitre_feed_available: File.file?(MITRE_FEED),
          note: 'Katalog gerçek kural/senaryo dosyalarıdır. MTTD/MTTR yalnızca doğrulanmış gerçek vaka kayıtlarından hesaplanır; geriye dönük eşleşme MTTD değildir.'
        )
      rescue => e
        error(e)
      end

      # ------------------------- GERÇEK VAKA KAYITLARI -------------------------

      def cases
        rows = read_cases
        return sanitize(status: 'unavailable', reason: 'cases_file_missing',
                        cases_file: CASES_FILE, cases: [], simulated: false) unless File.file?(CASES_FILE)
        sanitize(status: 'completed', cases_file: CASES_FILE,
                 total: rows.length, cases: rows, simulated: false,
                 note: 'Yalnızca operatörün eklediği kayıtlar; verified:true olanlar zaman metriğine girer.')
      rescue => e
        error(e)
      end

      def add_case(input)
        input ||= {}
        title = safe_text(input['title'] || input[:title], 160).strip
        return err('title_required') if title.empty?

        event_time = parse_time(input['event_time'] || input[:event_time])
        detected_at = parse_time(input['detected_at'] || input[:detected_at])
        return err('event_time_invalid') unless event_time
        return err('detected_at_invalid') unless detected_at
        return err('time_order_invalid') if detected_at < event_time

        responded_at = parse_time(input['responded_at'] || input[:responded_at])
        resolved_at = parse_time(input['resolved_at'] || input[:resolved_at])
        return err('responded_at_before_detection') if responded_at && responded_at < detected_at
        return err('resolved_at_before_response') if resolved_at && resolved_at < (responded_at || detected_at)

        verified = parse_bool(input['verified'] || input[:verified])
        row = {
          'id' => "dc_#{SecureRandom.hex(5)}",
          'title' => title,
          'event_time' => event_time.utc.iso8601,
          'detected_at' => detected_at.utc.iso8601,
          'responded_at' => responded_at&.utc&.iso8601,
          'resolved_at' => resolved_at&.utc&.iso8601,
          'detector' => safe_text(input['detector'] || input[:detector], 120).strip,
          'rule_ids' => list_param(input['rule_ids'] || input[:rule_ids]),
          'technique_ids' => list_param(input['technique_ids'] || input[:technique_ids]).map { |v| v.upcase },
          'verified' => verified,
          'note' => safe_text(input['note'] || input[:note], 400).strip,
          'created_at' => Time.now.utc.iso8601
        }
        return err('detector_required') if row['detector'].empty?

        rows = read_cases
        return err('case_limit_reached') if rows.length >= MAX_CASES
        rows << row
        write_json(CASES_FILE, rows)
        audit('detection_case_added', { id: row['id'], verified: verified })
        sanitize(status: 'completed', case: row, total: rows.length, simulated: false,
                 note: verified ? 'Gerçek olay kaydı doğrulandı; zaman metriğine dahil edilir.'
                                : 'Doğrulanmadı; zaman metriğine dahil edilmez.')
      rescue => e
        error(e)
      end

      # ------------------------- GÖZLENEN TESPİTLER -------------------------

      def ingest_sigma(match_result)
        return err('sigma_result_invalid') unless match_result.is_a?(Hash)
        return err('sigma_match_not_completed', status: match_result[:status] || match_result['status']) unless
          (match_result[:status] || match_result['status']).to_s == 'completed'

        matches = Array(match_result[:matches] || match_result['matches'])
        now = Time.now.utc.iso8601
        appended = 0
        @mutex.synchronize do
          existing = read_observations.map { |o| o['dedupe_key'] }.to_h { |k| [k, true] }
          FileUtils.mkdir_p(File.dirname(DETECTION_LOG))
          File.open(DETECTION_LOG, 'a') do |f|
            matches.each do |m|
              rule_id = m[:rule_id] || m['rule_id']
              event_id = m[:event_id] || m['event_id']
              stamp = m[:timestamp] || m['timestamp']
              key = "sigma|#{rule_id}|#{event_id}|#{stamp}"
              next if existing[key]
              row = {
                'dedupe_key' => key,
                'source' => 'sigma',
                'rule_id' => rule_id,
                'rule_title' => m[:rule_title] || m['rule_title'],
                'level' => m[:level] || m['level'],
                'event_id' => event_id,
                'event_timestamp' => stamp,
                'channel' => m[:channel] || m['channel'],
                'detected_at' => now,
                'basis' => 'retrospective_sigma_match',
                'timing_eligible' => false,
                'created_at' => now
              }
              f.puts(JSON.generate(row))
              existing[key] = true
              appended += 1
            end
          end
        end
        audit('detection_sigma_ingested', { appended: appended, matches: matches.length })
        sanitize(status: 'completed', appended: appended, evaluated_matches: matches.length,
                 observations: read_observations.length, simulated: false,
                 note: 'Geriye dönük log eşleşmesidir; MTTD hesabına girmez. Kapsam kanıtı olarak kullanılır.')
      rescue => e
        error(e)
      end

      def ingest_exercise
        return sanitize(status: 'unavailable', reason: 'exercise_file_missing',
                        exercise_file: EXERCISE_FILE, simulated: false) unless File.file?(EXERCISE_FILE)
        data = read_json(EXERCISE_FILE, {})
        exercises = data['exercises'] || {}
        now = Time.now.utc.iso8601
        appended = 0
        @mutex.synchronize do
          existing = read_observations.map { |o| o['dedupe_key'] }.to_h { |k| [k, true] }
          FileUtils.mkdir_p(File.dirname(DETECTION_LOG))
          File.open(DETECTION_LOG, 'a') do |f|
            exercises.each_value do |ex|
              next unless ex.is_a?(Hash)
              referee = ex['referee'] || {}
              Array(ex['steps']).each do |step|
                next unless step.is_a?(Hash)
                decision = referee[step['id'].to_s]
                next unless decision.is_a?(Hash) && decision['detection'] == true
                key = "exercise|#{ex['id']}|#{step['id']}"
                next if existing[key]
                row = {
                  'dedupe_key' => key,
                  'source' => 'exercise_referee',
                  'exercise_id' => ex['id'],
                  'step_id' => step['id'],
                  'module' => step['module'],
                  'target' => step['target'],
                  'expected_detection' => step['expected_detection'],
                  'detected_at' => decision['updated_at'] || now,
                  'observed' => decision['observed'],
                  'basis' => 'referee_confirmed_detection',
                  'timing_eligible' => false,
                  'created_at' => now
                }
                f.puts(JSON.generate(row))
                existing[key] = true
                appended += 1
              end
            end
          end
        end
        audit('detection_exercise_ingested', { appended: appended })
        sanitize(status: 'completed', appended: appended,
                 observations: read_observations.length, simulated: false,
                 note: 'Hakem onaylı tespitler kapsam kanıtıdır; gerçek zamanlı MTTD için vaka kaydı gerekir.')
      rescue => e
        error(e)
      end

      # ------------------------- KATALOG / KAPSAM / GAP -------------------------

      def catalog
        items = []
        sigma_files.each do |path|
          rule = load_yaml(File.read(path))
          next unless rule.is_a?(Hash)
          id = safe_text(rule['id'], 120).strip
          next if id.empty?
          items << {
            'key' => "sigma:#{id}", 'source' => 'sigma', 'id' => id,
            'title' => safe_text(rule['title'], 200).strip,
            'level' => rule['level'], 'tags' => Array(rule['tags']).map { |t| safe_text(t, 60) },
            'file' => File.basename(path)
          }
        end

        if File.file?(SCENARIO_FILE)
          scenarios = read_json(SCENARIO_FILE, {})['scenarios'] || {}
          scenarios.each_value do |sc|
            next unless sc.is_a?(Hash)
            Array(sc['steps']).each do |step|
              next unless step.is_a?(Hash) && !step['id'].to_s.empty?
              items << {
                'key' => "exercise:#{sc['id']}:#{step['id']}",
                'source' => 'exercise_scenario',
                'id' => "#{sc['id']}/#{step['id']}",
                'title' => safe_text(step['title'], 200).strip,
                'module' => step['module'], 'target' => step['target'],
                'expected_detection' => safe_text(step['expected_detection'], 200).strip
              }
            end
          end
        end

        return sanitize(status: 'unavailable', reason: 'catalog_empty',
                        simulated: false, note: 'Ne gerçek Sigma kuralı ne gerçek senaryo adımı var; kapsam yüzdesi üretilmez.') if items.empty?
        sanitize(status: 'completed', total: items.length, items: items, simulated: false)
      rescue => e
        error(e)
      end

      def coverage
        cat = catalog
        return cat if cat[:status] != 'completed'

        observations = read_observations
        cases = read_cases
        observed_keys = {}
        observations.each do |o|
          case o['source']
          when 'sigma'
            observed_keys["sigma:#{o['rule_id']}"] ||= { count: 0, sources: [] }
            observed_keys["sigma:#{o['rule_id']}"][:count] += 1
            observed_keys["sigma:#{o['rule_id']}"][:sources] << 'sigma_match'
          when 'exercise_referee'
            key = "exercise:#{o['exercise_id']}:#{o['step_id']}"
            observed_keys[key] ||= { count: 0, sources: [] }
            observed_keys[key][:count] += 1
            observed_keys[key][:sources] << 'referee'
          end
        end
        cases.each do |c|
          next unless c['verified'] == true
          Array(c['rule_ids']).each do |rid|
            key = "sigma:#{rid}"
            observed_keys[key] ||= { count: 0, sources: [] }
            observed_keys[key][:count] += 1
            observed_keys[key][:sources] << 'verified_case'
          end
        end

        items = cat[:items].map do |item|
          ev = observed_keys[item[:key] || item['key']]
          item.merge(
            observed: !ev.nil?,
            observation_count: ev ? ev[:count] : 0,
            evidence_sources: ev ? ev[:sources].uniq : []
          )
        end
        covered = items.count { |i| i[:observed] || i['observed'] }
        gaps = items.reject { |i| i[:observed] || i['observed'] }.map do |i|
          {
            key: i[:key] || i['key'], source: i[:source] || i['source'],
            title: i[:title] || i['title'],
            status: 'no_observed_detection',
            note: 'Bu katalog maddesi için gerçek tespit kaydı yok; kaption eksikliği kanıtı değildir.'
          }
        end

        technique_ids = cases.flat_map { |c| Array(c['technique_ids']) }.uniq
        attack = mitre_resolve(technique_ids)
        sanitize(
          status: 'completed',
          simulated: false,
          catalog_total: items.length,
          observed_count: covered,
          observed_coverage_ratio: (covered.to_f / items.length).round(3),
          observations_total: observations.length,
          verified_cases: cases.count { |c| c['verified'] == true },
          items: items,
          gaps: gaps,
          attack_mapping: attack,
          note: 'Kapsam yalnızca kaydedilen gerçek tespitlerden hesaplanır; ortamın gerçek kapsamını kanıtlamaz. Gap = gözlenmemiş tespit, eksik olduğu iddiası değildir.'
        )
      rescue => e
        error(e)
      end

      # ------------------------- MTTD / MTTR -------------------------

      def metrics
        cases = read_cases
        return sanitize(status: 'unavailable', reason: 'cases_file_missing',
                        cases_file: CASES_FILE, simulated: false) unless File.file?(CASES_FILE)

        eligible = []
        excluded = { unverified: 0, missing_timestamps: 0, invalid_order: 0 }
        cases.each do |c|
          if c['verified'] != true
            excluded[:unverified] += 1
            next
          end
          e = parse_time(c['event_time'])
          d = parse_time(c['detected_at'])
          r = parse_time(c['responded_at'])
          res = parse_time(c['resolved_at'])
          if !e || !d
            excluded[:missing_timestamps] += 1
            next
          end
          if d < e || (r && r < d) || (res && res < (r || d))
            excluded[:invalid_order] += 1
            next
          end
          eligible << {
            'id' => c['id'], 'title' => c['title'], 'detector' => c['detector'],
            'mttd_seconds' => d - e,
            'time_to_respond_seconds' => r ? (r - d) : nil,
            'time_to_resolve_seconds' => res ? (res - d) : nil
          }
        end

        if eligible.empty?
          return sanitize(status: 'not_evaluated', reason: 'no_verified_timing_cases',
                          total_cases: cases.length, excluded: excluded, simulated: false,
                          note: 'Doğrulanmış ve zaman sırası geçerli gerçek vaka yok; 0 veya "hızlı" denmez.')
        end

        mttd = stats(eligible.map { |r| r['mttd_seconds'] })
        ttr = stats(eligible.map { |r| r['time_to_respond_seconds'] }.compact)
        resolution = stats(eligible.map { |r| r['time_to_resolve_seconds'] }.compact)
        sanitize(
          status: 'completed',
          simulated: false,
          definitions: {
            'MTTD' => 'event_time → detected_at (doğrulanmış gerçek vaka)',
            'MTTR_respond' => 'detected_at → responded_at',
            'MTTR_resolve' => 'detected_at → resolved_at'
          },
          total_cases: cases.length,
          eligible_cases: eligible.length,
          excluded: excluded,
          mttd: mttd,
          mttr_respond: ttr,
          mttr_resolve: resolution,
          cases: eligible,
          note: 'Geriye dönük Sigma eşleşmeleri ve hakem kararları MTTD’ye girmez; yalnızca gerçek vaka kayıtları kullanılır.'
        )
      rescue => e
        error(e)
      end

      # ------------------------- HELPERS -------------------------

      def sigma_files
        return [] unless Dir.exist?(SIGMA_DIR)
        Dir.glob(File.join(SIGMA_DIR, '*.{yml,yaml}')).sort
      end

      def read_cases
        data = read_json(CASES_FILE, [])
        rows = data.is_a?(Hash) ? (data['cases'] || []) : data
        rows.is_a?(Array) ? rows.select { |r| r.is_a?(Hash) }.first(MAX_CASES) : []
      rescue
        []
      end

      def read_observations
        return [] unless File.file?(DETECTION_LOG)
        File.readlines(DETECTION_LOG).last(MAX_OBSERVATIONS).map do |line|
          JSON.parse(line) rescue nil
        end.compact.select { |r| r.is_a?(Hash) }
      rescue
        []
      end

      def list_param(value)
        case value
        when Array then value.map { |v| safe_text(v, 120).strip }.reject(&:empty?).uniq.first(20)
        when String
          text = safe_text(value, 500).strip
          return [] if text.empty?
          if text.start_with?('[')
            parsed = JSON.parse(text) rescue nil
            parsed.is_a?(Array) ? parsed.map { |v| safe_text(v, 120).strip }.reject(&:empty?).first(20) : [text]
          else
            text.split(/[,\s]+/).map(&:strip).reject(&:empty?).uniq.first(20)
          end
        else
          []
        end
      end

      def parse_bool(value)
        return true if value == true
        return false if value == false
        case safe_text(value, 20).strip.downcase
        when 'true', '1', 'yes', 'evet' then true
        else false
        end
      end

      def parse_time(value)
        return nil if value.nil? || value.to_s.strip.empty?
        (Time.parse(value.to_s) rescue nil)&.utc
      end

      def stats(values)
        return nil if values.empty?
        sorted = values.map(&:to_f).sort
        n = sorted.length
        median = n.odd? ? sorted[n / 2] : (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
        p90 = sorted[[(0.9 * n).ceil - 1, 0].max]
        {
          count: n,
          mean_seconds: (sorted.sum / n).round,
          mean: human(sorted.sum / n),
          median_seconds: median.round,
          median: human(median),
          p90_seconds: p90.round,
          p90: human(p90),
          min_seconds: sorted.first.round,
          max_seconds: sorted.last.round
        }
      end

      def human(seconds)
        return nil if seconds.nil?
        s = seconds.to_i
        return "#{s}s" if s < 60
        m, rem = s.divmod(60)
        return "#{m}m #{rem}s" if m < 60
        h, rm = m.divmod(60)
        "#{h}h #{rm}m"
      end

      def mitre_resolve(ids)
        ids = Array(ids).map { |v| safe_text(v, 30).strip.upcase }.reject(&:empty?).uniq
        return { status: 'unavailable', reason: 'mitre_feed_unavailable',
                 technique_ids: ids, verified_ids: [], simulated: false,
                 note: 'Resmi çevrimdışı feed yok; technique ID doğrulanmaz, örnek TTP üretilmez.' } unless File.file?(MITRE_FEED)

        data = JSON.parse(File.read(MITRE_FEED)) rescue nil
        objects = data.is_a?(Hash) ? (data['objects'] || data['techniques'] || []) : (data.is_a?(Array) ? data : [])
        index = {}
        objects.each do |obj|
          next unless obj.is_a?(Hash) && obj['type'] == 'attack-pattern'
          ref = Array(obj['external_references']).find { |r| r.is_a?(Hash) && r['source_name'].to_s == 'mitre-attack' }
          next if ref.nil? || ref['external_id'].to_s.empty?
          index[ref['external_id'].to_s.upcase] = safe_text(obj['name'], 200)
        end
        resolved = ids.map do |id|
          { technique_id: id, name: index[id], verified_against_feed: !index[id].nil? }
        end
        { status: 'completed', technique_ids: ids, resolved: resolved,
          verified_ids: resolved.select { |r| r[:verified_against_feed] }.map { |r| r[:technique_id] },
          simulated: false, note: 'Adlar yalnızca resmi çevrimdışı feed’den okundu.' }
      rescue => e
        { status: 'error', reason: e.class.to_s, message: safe_text(e.message, 200),
          technique_ids: ids, simulated: false }
      end

      def load_yaml(text)
        YAML.safe_load(text, permitted_classes: [], aliases: false)
      rescue ArgumentError
        YAML.safe_load(text, [], [], false)
      end

      def read_json(path, default)
        return default unless File.file?(path)
        parsed = JSON.parse(File.read(path)) rescue nil
        parsed.nil? ? default : parsed
      end

      def write_json(path, data)
        FileUtils.mkdir_p(File.dirname(path))
        tmp = "#{path}.#{SecureRandom.hex(4)}.tmp"
        File.open(tmp, 'w', 0600) { |f| f.write(JSON.pretty_generate(data)) }
        File.rename(tmp, path)
      end

      def audit(action, result)
        return unless defined?(NetworkAnalyzer::AuthzScope)
        NetworkAnalyzer::AuthzScope.audit_action(action: action, target: '127.0.0.1', result: result)
      rescue
        nil
      end

      def safe_text(value, max = 4000)
        s = value.to_s.dup
        begin
          s = s.encode(Encoding::UTF_8, invalid: :replace, undef: :replace, replace: '?') unless s.encoding == Encoding::UTF_8
        rescue
          s = s.force_encoding(Encoding::UTF_8).scrub('?')
        end
        s.delete("\0")[0, max]
      rescue
        value.to_s.b.gsub(/[^\x20-\x7E\r\n\t]/, '?').force_encoding(Encoding::UTF_8)[0, max]
      end

      def sanitize(value)
        case value
        when Hash then value.each_with_object({}) { |(k, v), h| h[k] = sanitize(v) }
        when Array then value.map { |v| sanitize(v) }
        when String then safe_text(value)
        else value
        end
      end

      def err(reason, extra = {})
        { status: 'error', ok: false, reason: reason, simulated: false }.merge(extra)
      end

      def error(exc)
        err(exc.class.to_s, message: safe_text(exc.message, 240))
      end
    end
  end
end
