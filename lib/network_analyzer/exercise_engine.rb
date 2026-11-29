# lib/network_analyzer/exercise_engine.rb
# Exercise Control & Timeline + Scenario Builder + Scoring & Referee.
#
# Zaman çizelgesi yalnızca gerçek olaylardan derlenir:
#   - STATE[:network_events]
#   - log/authorized_actions.jsonl
#   - FindingAggregator anlık özeti
#   - doğrulanmış impact sonuçları
# Senaryolar plan kaydıdır; motor yeni saldırı çalıştırmaz.
# Skor yalnızca gerçek yürütme kanıtı + hakem kararıdır; tespit başarısı
# hakem onayı olmadan iddia edilmez.

require 'json'
require 'time'
require 'digest'
require 'securerandom'
require 'fileutils'

module NetworkAnalyzer
  module ExerciseEngine
    SCENARIO_FILE = ENV['NETANALYZER_SCENARIO_FILE'] ||
                    File.expand_path('../../config/exercise_scenarios.json', __dir__)
    STATE_FILE = ENV['NETANALYZER_EXERCISE_FILE'] ||
                 File.expand_path('../../config/exercise_state.json', __dir__)
    AUDIT_FILE = ENV['NETANALYZER_AUDIT_FILE'] ||
                 File.expand_path('../../log/authorized_actions.jsonl', __dir__)

    ALLOWED_MODULES = %w[
      discovery port_scan vuln_scan web_app_test compliance credentialed
      impact honeypot cloud dhcp ml
    ].freeze
    LOCAL_ONLY_MODULES = %w[cloud dhcp ml].freeze
    MODULE_ACTIONS = {
      'discovery' => 'scan', 'port_scan' => 'scan', 'vuln_scan' => 'vuln',
      'web_app_test' => 'vuln', 'compliance' => 'compliance',
      'credentialed' => 'credentialed', 'impact' => 'impact',
      'honeypot' => 'scan', 'cloud' => nil, 'dhcp' => nil, 'ml' => nil
    }.freeze
    MODULE_PATTERNS = {
      'discovery' => /discover|network_discovered|devices_discovered|auto_start/i,
      'port_scan' => /nmap|portscan|port_scan/i,
      'vuln_scan' => /vuln|cve|nuclei|testssl/i,
      'web_app_test' => /web|http|testssl|nuclei/i,
      'compliance' => /compliance/i,
      'credentialed' => /credentialed|ssh|patch_audit/i,
      'impact' => /impact|poc/i,
      'honeypot' => /honeypot/i,
      'cloud' => /cloud/i,
      'dhcp' => /dhcp/i,
      'ml' => /anomaly|\bml\b|ml_detect/i
    }.freeze

    @mutex = Mutex.new

    class << self
      def status
        scenarios = read_json(SCENARIO_FILE, 'scenarios' => {})
        exercise_data = read_json(STATE_FILE, 'exercises' => {})
        active = exercise_data['exercises'].values.find { |e| e['status'] == 'running' }
        sanitize(
          status: 'available',
          simulated: false,
          scenario_file: SCENARIO_FILE,
          exercise_file: STATE_FILE,
          audit_file: AUDIT_FILE,
          scenario_count: scenarios['scenarios'].length,
          exercise_count: exercise_data['exercises'].length,
          active_exercise_id: active ? active['id'] : nil,
          allowed_modules: ALLOWED_MODULES,
          note: "Senaryolar plan kaydıdır; bu motor yeni saldırı çalıştırmaz. Zaman çizelgesi gerçek olaylardan derlenir."
        )
      rescue => e
        sanitize(status: 'error', reason: e.class.to_s, error: safe_text(e.message, 200), simulated: false)
      end

      def list_scenarios
        data = read_json(SCENARIO_FILE, 'scenarios' => {})
        sanitize(
          status: 'completed',
          total: data['scenarios'].length,
          scenarios: data['scenarios'].values.sort_by { |s| s['created_at'].to_s }.reverse
        )
      rescue => e
        error(e)
      end

      def list_exercises
        data = read_json(STATE_FILE, 'exercises' => {})
        sanitize(
          status: 'completed',
          total: data['exercises'].length,
          exercises: data['exercises'].values.map { |e| e.reject { |k, _| k == 'timeline' } }
                            .sort_by { |e| e['started_at'].to_s }.reverse
        )
      rescue => e
        error(e)
      end

      def create_scenario(name:, description: nil, steps: nil, operator: nil)
        @mutex.synchronize do
          title = safe_text(name, 160).strip
          return err('empty_name') if title.empty?

          items = validate_steps(steps)
          return err('invalid_steps', detail: 'steps dizisi boş olamaz') unless items.is_a?(Array) && !items.empty?
          return err('invalid_steps', detail: items) if items.any? { |x| x[:error] }

          id = "sc_#{SecureRandom.hex(5)}"
          now = Time.now.utc.iso8601
          data = read_json(SCENARIO_FILE, 'scenarios' => {})
          scenario = {
            'id' => id, 'name' => title, 'description' => safe_text(description, 1200),
            'operator' => op(operator), 'created_at' => now, 'status' => 'planned',
            'steps' => items
          }
          data['scenarios'][id] = scenario
          write_json(SCENARIO_FILE, data)
          audit('exercise_scenario_created', id, { steps: items.length }, operator)
          sanitize(status: 'completed', scenario: scenario, simulated: false)
        end
      rescue => e
        error(e)
      end

      def start_exercise(scenario_id:, operator: nil)
        @mutex.synchronize do
          sid = safe_text(scenario_id, 128).strip
          scenarios = read_json(SCENARIO_FILE, 'scenarios' => {})
          scenario = scenarios['scenarios'][sid]
          return err('scenario_not_found', id: sid) unless scenario

          state_data = read_json(STATE_FILE, 'exercises' => {})
          if state_data['exercises'].values.any? { |e| e['status'] == 'running' }
            return err('exercise_already_running')
          end

          id = "ex_#{SecureRandom.hex(5)}"
          now = Time.now.utc.iso8601
          exercise = {
            'id' => id, 'scenario_id' => sid, 'name' => scenario['name'].to_s,
            'operator' => op(operator), 'started_at' => now, 'ended_at' => nil,
            'status' => 'running', 'steps' => scenario['steps'] || [],
            'timeline' => [], 'referee' => {}
          }
          state_data['exercises'][id] = exercise
          write_json(STATE_FILE, state_data)
          audit('exercise_started', id, { scenario_id: sid, steps: exercise['steps'].length }, operator)
          sanitize(status: 'completed', exercise: public_exercise(exercise), simulated: false)
        end
      rescue => e
        error(e)
      end

      def collect_timeline(exercise_id:, state: nil)
        @mutex.synchronize do
          eid = safe_text(exercise_id, 128).strip
          data = read_json(STATE_FILE, 'exercises' => {})
          ex = data['exercises'][eid]
          return err('exercise_not_found', id: eid) unless ex

          events = build_events(ex, state || {})
          seen = ex['timeline'].each_with_object({}) { |ev, h| h[ev['id']] = true }
          added = 0
          events.each do |ev|
            next if seen[ev['id']]
            ex['timeline'] << ev
            seen[ev['id']] = true
            added += 1
          end
          write_json(STATE_FILE, data)
          audit('exercise_timeline_collected', eid, { added: added, total: ex['timeline'].length }, ex['operator'])
          sanitize(
            status: 'completed', exercise_id: eid, added: added,
            timeline_count: ex['timeline'].length,
            by_source: ex['timeline'].each_with_object(Hash.new(0)) { |ev, h| h[ev['source']] += 1 },
            timeline: ex['timeline'].last(200), simulated: false
          )
        end
      rescue => e
        error(e)
      end

      def score_exercise(exercise_id:)
        @mutex.synchronize do
          eid = safe_text(exercise_id, 128).strip
          data = read_json(STATE_FILE, 'exercises' => {})
          ex = data['exercises'][eid]
          return err('exercise_not_found', id: eid) unless ex

          steps = Array(ex['steps'])
          if steps.empty?
            return sanitize(status: 'not_evaluated', exercise_id: eid, reason: 'no_steps', score: nil, simulated: false)
          end

          rows = steps.map { |step| score_step(step, ex) }
          observed = rows.count { |r| r[:execution_observed] }
          decided = rows.select { |r| !r[:referee_detection].nil? }
          detected = decided.count { |r| r[:referee_detection] == true }
          rate = observed.to_f / steps.length

          sanitize(
            status: 'completed',
            exercise_id: eid,
            exercise_status: ex['status'].to_s,
            score: (rate * 100).round(1),
            score_meaning: 'gerçek yürütme kanıtı oranı; tespit başarısı değildir',
            execution_rate: rate.round(3),
            execution_observed: observed,
            steps_total: steps.length,
            detection_rate: decided.empty? ? nil : (detected.to_f / decided.length).round(3),
            detection_decisions: decided.length,
            referee_coverage: (decided.length.to_f / steps.length).round(3),
            timeline_count: ex['timeline'].length,
            steps: rows,
            note: "Hakem kararı olmadan tespit başarısı iddia edilmez; detection_rate #{decided.empty? ? 'not_evaluated' : 'referee decisions only'}.",
            simulated: false
          )
        end
      rescue => e
        error(e)
      end

      def referee_decision(exercise_id:, step_id:, observed:, detection:, note: nil, operator: nil)
        @mutex.synchronize do
          eid = safe_text(exercise_id, 128).strip
          sid = safe_text(step_id, 128).strip
          data = read_json(STATE_FILE, 'exercises' => {})
          ex = data['exercises'][eid]
          return err('exercise_not_found', id: eid) unless ex
          unless Array(ex['steps']).any? { |s| s['id'].to_s == sid }
            return err('step_not_found', id: sid,
                     hint: "Adım ID'si senaryodaki s1 gibi bir değerdir; operatör adı veya tatbikat ID'si değil.",
                     exercise_id: eid)
          end

          obs = parse_bool(observed)
          det = parse_bool(detection)
          return err('invalid_observed_value') if obs.nil?

          ex['referee'][sid] = {
            'observed' => obs,
            'detection' => det,
            'note' => safe_text(note, 1200),
            'operator' => op(operator),
            'updated_at' => Time.now.utc.iso8601
          }
          write_json(STATE_FILE, data)
          audit('exercise_referee_set', eid, { step_id: sid, observed: obs, detection: det }, operator)
          sanitize(status: 'completed', exercise_id: eid, step_id: sid, referee: ex['referee'][sid], simulated: false)
        end
      rescue => e
        error(e)
      end

      def stop_exercise(exercise_id:, operator: nil, aborted: false)
        @mutex.synchronize do
          eid = safe_text(exercise_id, 128).strip
          data = read_json(STATE_FILE, 'exercises' => {})
          ex = data['exercises'][eid]
          return err('exercise_not_found', id: eid) unless ex
          return err('already_finished', exercise_status: ex['status'], exercise_id: eid,
                     hint: 'Bu tatbikat zaten bitmiş veya iptal edilmiş. Başlat / Bitir döngüsü için yeni bir tatbikat oluşturun.') unless ex['status'] == 'running'

          ex['status'] = aborted ? 'aborted' : 'completed'
          ex['ended_at'] = Time.now.utc.iso8601
          ev = make_event(
            source: 'exercise_control', type: aborted ? 'exercise_aborted' : 'exercise_completed',
            message: aborted ? "Exercise aborted: #{eid}" : "Exercise completed: #{eid}",
            data: { exercise_id: eid, status: ex['status'] },
            id_seed: "#{eid}|control|#{ex['status']}"
          )
          ex['timeline'] << ev
          write_json(STATE_FILE, data)
          audit(aborted ? 'exercise_aborted' : 'exercise_completed', eid, { status: ex['status'] }, operator)
          sanitize(status: 'completed', exercise: public_exercise(ex), simulated: false)
        end
      rescue => e
        error(e)
      end

      private

      def err(reason, extra = {})
        { status: 'error', ok: false, reason: reason, simulated: false }.merge(extra)
      end

      def error(exc)
        err(exc.class.to_s, message: safe_text(exc.message, 240))
      end

      def op(value)
        s = safe_text(value, 128).strip
        s.empty? ? 'ANONYMOUS' : s
      end

      def parse_bool(value)
        case value
        when true, 'true', 'yes', '1', 1 then true
        when false, 'false', 'no', '0', 0 then false
        when nil, '' then nil
        else nil
        end
      end

      def validate_steps(steps)
        return nil unless steps.is_a?(Array) && !steps.empty?
        steps.first(50).each_with_index.map do |row, i|
          unless row.is_a?(Hash)
            next({ error: "step_#{i + 1}_not_object" })
          end

          mod = safe_text(row['module'] || row[:module], 64).strip.downcase
          title = safe_text(row['title'] || row[:title], 200).strip
          target = safe_text(row['target'] || row[:target], 128).strip
          action = MODULE_ACTIONS[mod]
          step_id = safe_text(row['id'] || row[:id], 64).strip
          step_id = "s#{i + 1}" if step_id.empty?
          next({ error: "step_#{i + 1}_invalid_module" }) unless ALLOWED_MODULES.include?(mod)
          next({ error: "step_#{i + 1}_target_required" }) if target.empty? && !LOCAL_ONLY_MODULES.include?(mod)

          unless target.empty?
            allowed, scope_info = if defined?(NetworkAnalyzer::AuthzScope)
                                    NetworkAnalyzer::AuthzScope.authorized?(target, action)
                                  else
                                    [false, 'authz_engine_unavailable']
                                  end
            next({ error: "step_#{i + 1}_out_of_scope", target: target, detail: scope_info }) unless allowed
          end

          {
            'id' => step_id, 'title' => title.empty? ? mod : title,
            'module' => mod, 'target' => target,
            'action' => action.to_s,
            'expected_detection' => safe_text(row['expected_detection'] || row[:expected_detection], 400)
          }
        end
      end

      def build_events(exercise, state)
        out = []
        start = Time.parse(exercise['started_at'].to_s) rescue Time.at(0)

        Array(state[:network_events]).each do |ev|
          next unless ev.is_a?(Hash)
          ts = if ev[:timestamp_f]
                 Time.at(ev[:timestamp_f].to_f)
               else
                 (Time.parse(ev[:timestamp].to_s) rescue nil)
               end
          next unless ts && ts >= start
          out << make_event(
            source: 'network_event', type: ev[:type], message: ev[:message],
            data: ev[:data] || {}, timestamp: ts.utc.iso8601
          )
        end

        if File.file?(AUDIT_FILE)
          File.readlines(AUDIT_FILE).last(1000).each do |line|
            begin
              row = JSON.parse(line)
              next unless row.is_a?(Hash)
              ts = Time.parse(row['timestamp'].to_s) rescue nil
              next unless ts && ts >= start
              out << make_event(
                source: 'audit_log', type: row['event'],
                message: "#{row['event']} #{row['target']}".strip,
                data: row, timestamp: ts.utc.iso8601
              )
            rescue JSON::ParserError
              next
            end
          end
        end

        if defined?(NetworkAnalyzer::FindingAggregator)
          snap = NetworkAnalyzer::FindingAggregator.snapshot(state)
          out << make_event(
            source: 'finding_summary', type: 'finding_summary',
            message: "Finding özeti: #{snap[:total]} gerçek bulgu",
            data: { total: snap[:total], counts: snap[:counts], by_source: snap[:by_source] },
            timestamp: Time.now.utc.iso8601,
            id_seed: "#{exercise['id']}|finding_summary|#{snap[:total]}|#{snap[:counts].hash}"
          )
        end

        (state[:impact_results] || {}).each_value do |r|
          next unless r.is_a?(Hash) && r[:verified] == true
          ts = Time.parse((r[:started_at] || r[:end_time]).to_s) rescue Time.now
          next if ts < start
          out << make_event(
            source: 'impact_result', type: 'verified_impact',
            message: "Doğrulanmış etki: #{r[:poc_type] || 'PoC'}",
            data: { target: r[:target], poc_type: r[:poc_type], task_id: r[:task_id] },
            timestamp: ts.utc.iso8601,
            id_seed: "impact|#{r[:task_id] || r[:id]}|#{r[:started_at]}"
          )
        end

        out
      end

      def make_event(source:, type:, message:, data:, timestamp: Time.now.utc.iso8601, id_seed: nil)
        payload = sanitize(data || {})
        seed = id_seed || begin
          serialized = JSON.generate(payload) rescue payload.to_s
          [source, type, message, serialized].join('|')
        end
        {
          'id' => Digest::SHA1.hexdigest(seed)[0, 16],
          'source' => safe_text(source, 64),
          'timestamp' => safe_text(timestamp, 64),
          'type' => safe_text(type, 96),
          'message' => safe_text(message, 600),
          'data' => payload
        }
      end

      def score_step(step, exercise)
        sid = step['id'].to_s
        pattern = MODULE_PATTERNS[step['module'].to_s] || /.*/i
        target = step['target'].to_s
        matches = exercise['timeline'].select do |ev|
          text = event_text(ev)
          next false unless text.match?(pattern)
          target.empty? || text.include?(target)
        end.map do |ev|
          { id: ev['id'], source: ev['source'], timestamp: ev['timestamp'], type: ev['type'] }
        end

        ref = exercise['referee'][sid]
        detected = ref ? ref['detection'] : nil
        observed_by_ref = !!(ref && ref['observed'] == true)
        observed = matches.any? || observed_by_ref

        score = if !observed
                  0.0
                elsif detected == true
                  1.0
                elsif detected == false
                  0.5
                else
                  0.5
                end

        {
          step_id: sid,
          title: safe_text(step['title'], 200),
          module: safe_text(step['module'], 64),
          target: safe_text(target, 128),
          execution_observed: observed,
          timeline_evidence: matches.first(10),
          evidence_count: matches.length,
          referee_detection: detected,
          referee_observed: observed_by_ref,
          referee_note: ref ? safe_text(ref['note'], 400) : nil,
          score: score,
          scoring_note: if !observed
                          'Zaman çizelgesinde bu adım için gerçek yürütme kanıtı yok; skor 0.'
                        elsif detected.nil?
                          'Yürütme kanıtı var; tespit kararı hakem onayı bekliyor.'
                        else
                          'Hakem kararı uygulandı.'
                        end
        }
      end

      def event_text(event)
        serialized = begin
          JSON.generate(event['data'] || {})
        rescue
          ''
        end
        [event['type'], event['message'], serialized].join(' ')
      end

      def public_exercise(ex)
        ex.reject { |k, _| k == 'timeline' }.merge('timeline_count' => Array(ex['timeline']).length)
      end

      def read_json(path, default)
        return default unless File.file?(path)
        parsed = JSON.parse(File.read(path)) rescue nil
        parsed.is_a?(Hash) ? parsed : default
      end

      def write_json(path, data)
        dir = File.dirname(path)
        FileUtils.mkdir_p(dir)
        tmp = File.join(dir, ".exercise_#{Process.pid}_#{rand(1_000_000)}.tmp")
        File.write(tmp, JSON.pretty_generate(data))
        FileUtils.mv(tmp, path, force: true)
      end

      def audit(action, target, result, operator)
        return unless defined?(NetworkAnalyzer::AuthzScope)
        NetworkAnalyzer::AuthzScope.audit_action(
          action: action, target: target, result: result, operator: op(operator)
        )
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
