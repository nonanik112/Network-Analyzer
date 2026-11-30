# lib/network_analyzer/siem_engine.rb
# SIEM log collection + offline Sigma validation/matching + FIM + CIS-aligned
# local hardening audit.
#
# Kurallar:
#   - Yalnızca yerel makine; uzak host kabul edilmez.
#   - Günlükler salt-okunur komut/dosya ile toplanır; hiçbir olay üretilmez.
#   - Sigma kural dosyası veya log kaynağı yoksa status:"unavailable" döner;
#     "0 bulgu / uyumlu" iddiası yapılmaz.
#   - FIM karşılaştırması yalnızca operatörün aldığı gerçek baseline ile yapılır.
#   - CIS eşlemesi resmi benchmark değildir; politika dosyası yoksa hüküm verilmez.

require 'json'
require 'yaml'
require 'digest'
require 'time'
require 'open3'
require 'timeout'
require 'fileutils'
require 'securerandom'

module NetworkAnalyzer
  module SiemEngine
    ROOT = File.expand_path('../..', __dir__)
    SIGMA_DIR = ENV['NETANALYZER_SIGMA_DIR'] || File.join(ROOT, 'config', 'sigma_rules')
    FIM_FILE = ENV['NETANALYZER_FIM_FILE'] || File.join(ROOT, 'config', 'fim_baseline.json')
    POLICY_FILE = ENV['NETANALYZER_CIS_POLICY'] || File.join(ROOT, 'config', 'cis_policy.json')
    AUDIT_LOG = ENV['NETANALYZER_AUDIT_FILE'] || File.join(ROOT, 'log', 'authorized_actions.jsonl')

    WINDOWS_CHANNELS = %w[Security System Application PowerShell/Operational].freeze
    LINUX_SOURCES = %w[auth.log syslog secure journal].freeze
    MAX_EVENTS = 500
    MAX_PATHS = 50

    @mutex = Mutex.new

    class << self
      def status
        sanitize(
          status: 'available',
          simulated: false,
          local_only: true,
          platform: platform,
          sources: {
            windows_event_log: platform == 'windows',
            linux_syslog: %w[linux macos].include?(platform),
            application_audit_log: File.file?(AUDIT_LOG)
          },
          sigma: {
            directory: SIGMA_DIR,
            rule_files: rule_files.length,
            available: !rule_files.empty?
          },
          fim: {
            baseline_file: FIM_FILE,
            baseline_available: File.file?(FIM_FILE)
          },
          cis: {
            policy_file: POLICY_FILE,
            policy_available: File.file?(POLICY_FILE),
            official_cis_benchmark: false,
            note: 'Yerel hardening kontrolleri CIS ile uyumlu olacak şekilde eşlenir; resmi CIS benchmark sonucu değildir.'
          },
          note: 'Tüm veriler yerel ve gerçektir. Kaynak/rule/policy olmadan sonuç üretilmez.'
        )
      rescue => e
        error(e)
      end

      # ------------------------- LOG COLLECTION -------------------------

      def collect_logs(source: 'auto', channel: nil, limit: 100, query: nil)
        src = text(source, 40).strip.downcase
        src = 'auto' if src.empty?
        n = [[limit.to_i, 1].max, MAX_EVENTS].min
        filter = text(query, 120).strip
        filter = nil if filter.empty? || filter == '*'

        picked = src == 'auto' ? (platform == 'windows' ? 'windows' : 'syslog') : src
        raw =
          case picked
          when 'windows', 'eventlog' then windows_events(channel, n)
          when 'syslog', 'linux', 'journal' then linux_events(channel, n)
          when 'app_audit', 'audit' then app_audit_events(n)
          else return err('unsupported_source', source: picked)
          end
        return raw if raw[:status] != 'completed'

        events = raw[:events]
        if filter
          needle = filter.sub(/\A\*/, '').sub(/\*\z/, '').downcase
          events = events.select { |ev| event_text(ev).downcase.include?(needle) }
        end

        sanitize(
          status: 'completed',
          source: picked,
          channel: raw[:channel],
          requested: n,
          collected: events.length,
          truncated: raw[:truncated],
          filter: filter,
          events: events.first(n),
          simulated: false,
          parsing: raw[:parsing],
          verification: raw[:verification]
        )
      rescue => e
        error(e)
      end

      def windows_events(channel, limit)
        return err('unsupported_platform', platform: platform) unless platform == 'windows'
        name = text(channel, 64).strip
        name = 'Security' if name.empty?
        return err('channel_not_allowed', channel: name) unless WINDOWS_CHANNELS.include?(name)

        out, errs, code = run_capture('wevtutil', 'qe', name, '/f:text', "/c:#{limit}", '/rd:true', timeout: 30)
        if code != 0 || safe_text(out).strip.empty?
          fallback = { status: 'unavailable', reason: 'windows_event_log_unavailable',
                       channel: name, detail: clip(errs, 240), simulated: false }
          # Security kanalı çoğu zaman yönetici izni ister; gerçekten okunabilir bir kanal dene.
          if name == 'Security'
            alt = windows_events('System', limit)
            return alt if alt[:status] == 'completed'
          end
          return fallback
        end

        raw_text = safe_text(out).gsub("\r\n", "\n").gsub("\r", "\n")
        # wevtutil /f:text gerçek olay ayıracı "Event[n]:" satırıdır.
        # Boş satır ayıracı kullanmak olay açıklamasındaki paragrafları
        # ayrı olay sanardı (event_id:null sahte kayıtlar üretirdi).
        blocks = raw_text.split(/(?=^Event\[\d+\])/).map(&:strip).reject(&:empty?)
        marker_based = !blocks.empty?
        blocks = raw_text.split(/\n\s*\n/).map(&:strip).reject(&:empty?) if blocks.empty?
        events = blocks.first(limit).map { |b| parse_windows_block(b, name) }
        sanitize(status: 'completed', channel: name, events: events,
                 truncated: blocks.length > limit, verification: 'real_wevtutil_readonly',
                 parsing: marker_based ? 'event_blocks' : 'blank_line_fallback')
      end

      def linux_events(channel, limit)
        name = text(channel, 64).strip.downcase
        name = 'auth.log' if name.empty?
        return err('source_not_allowed', source: name) unless LINUX_SOURCES.include?(name)

        if name == 'journal'
          out, errs, code = run_capture('journalctl', '-n', limit.to_s, '--no-pager', '-o', 'short', timeout: 25)
          lines = code.zero? ? safe_text(out).lines.map(&:strip) : []
          verification = 'real_journalctl_readonly'
          detail = clip(errs, 240)
        else
          path = "/var/log/#{name}"
          return err('log_file_missing', path: path) unless File.file?(path)
          out, errs, code = run_capture('tail', '-n', limit.to_s, path, timeout: 20)
          lines = code.zero? ? safe_text(out).lines.map(&:strip) : []
          verification = 'real_tail_readonly'
          detail = clip(errs, 240)
        end
        return sanitize(status: 'unavailable', reason: 'log_read_failed', source: name,
                        detail: detail, simulated: false) if lines.empty?

        events = lines.reject(&:empty?).map { |line| parse_syslog_line(line, name) }
        sanitize(status: 'completed', channel: name, events: events,
                 truncated: lines.length > limit, verification: verification)
      end

      def app_audit_events(limit)
        return err('audit_log_missing', path: AUDIT_LOG) unless File.file?(AUDIT_LOG)
        rows = File.readlines(AUDIT_LOG).last(limit).map do |line|
          row = JSON.parse(line) rescue nil
          next nil unless row.is_a?(Hash)
          build_event(
            source: 'app_audit', channel: 'authorized_actions',
            timestamp: row['timestamp'], event_id: row['event'],
            level: nil, provider: row['operator'],
            computer: nil,
            message: "#{row['event']} #{row['target']}".strip,
            raw: JSON.generate(row)
          )
        end.compact
        sanitize(status: 'completed', channel: 'authorized_actions', events: rows,
                 truncated: false, verification: 'real_local_audit_log')
      rescue => e
        error(e)
      end

      # ------------------------- SIGMA -------------------------

      def rule_files
        return [] unless Dir.exist?(SIGMA_DIR)
        Dir.glob(File.join(SIGMA_DIR, '*.{yml,yaml}')).sort
      end

      def sigma_validate
        files = rule_files
        return sanitize(status: 'unavailable', reason: 'sigma_rules_missing',
                        directory: SIGMA_DIR, rules: [], simulated: false) if files.empty?

        rules = files.map do |path|
          parsed = begin
            load_yaml(File.read(path))
          rescue
            nil
          end
          errors = validate_rule(parsed)
          {
            file: File.basename(path), id: parsed.is_a?(Hash) ? parsed['id'] : nil,
            title: parsed.is_a?(Hash) ? parsed['title'] : nil,
            level: parsed.is_a?(Hash) ? parsed['level'] : nil,
            valid: errors.empty?, errors: errors
          }
        end
        sanitize(status: 'completed', directory: SIGMA_DIR, rules: rules,
                 total: rules.length, valid_count: rules.count { |r| r[:valid] },
                 invalid_count: rules.count { |r| !r[:valid] }, simulated: false)
      rescue => e
        error(e)
      end

      def sigma_match(source: 'auto', limit: 200, channel: nil)
        validation = sigma_validate
        return validation if validation[:status] != 'completed'
        valid_files = validation[:rules].select { |r| r[:valid] }.map { |r| r[:file] }
        return sanitize(status: 'unavailable', reason: 'no_valid_sigma_rules',
                        rules: validation[:rules], simulated: false) if valid_files.empty?

        logs = collect_logs(source: source, channel: channel, limit: limit)
        return logs if logs[:status] != 'completed'

        rules = valid_files.map { |f| File.join(SIGMA_DIR, f) }.map { |p| load_yaml(File.read(p)) }
        matches = []
        rules.each do |rule|
          logs[:events].each do |ev|
            fields = sigma_fields(ev)
            next unless logsource_match?(rule['logsource'], ev)
            next unless SigmaCondition.new(rule['detection']['condition'].to_s).match?(fields, rule['detection'])
            matches << {
              rule_id: rule['id'], rule_title: rule['title'], level: rule['level'],
              event_id: ev[:event_id], timestamp: ev[:timestamp],
              source: ev[:source], channel: ev[:channel], message: ev[:message]
            }
          end
        end
        sanitize(status: 'completed', simulated: false,
                 log_source: logs[:source], log_channel: logs[:channel],
                 evaluated_events: logs[:events].length, rules_evaluated: rules.length,
                 matched_count: matches.length, matches: matches.first(MAX_EVENTS),
                 note: 'Eşleşmeler yalnızca toplanan gerçek olaylardan üretilir; kural dosyaları tespit mantığıdır.')
      rescue => e
        error(e)
      end

      def validate_rule(rule)
        errors = []
        unless rule.is_a?(Hash)
          return ['rule_not_mapping']
        end
        errors << 'title_missing' if safe_text(rule['title']).strip.empty?
        errors << 'id_missing' if safe_text(rule['id']).strip.empty?
        errors << 'logsource_missing' unless rule['logsource'].is_a?(Hash)
        detection = rule['detection']
        errors << 'detection_missing' unless detection.is_a?(Hash)
        if detection.is_a?(Hash)
          errors << 'condition_missing' if safe_text(detection['condition']).strip.empty?
          sets = detection.keys.map(&:to_s).select { |k| k.start_with?('selection', 'filter') }
          errors << 'no_selection_set' unless sets.any? { |k| k.start_with?('selection') }
          sets.each do |k|
            errors << "#{k}_not_mapping" unless detection[k].is_a?(Hash)
          end
          if !safe_text(detection['condition']).strip.empty?
            begin
              SigmaCondition.new(detection['condition'].to_s).validate!(detection)
            rescue => e
              errors << "condition_invalid:#{e.class}"
            end
          end
        end
        errors
      end

      def sigma_fields(event)
        {
          'EventID' => event[:event_id], 'event_id' => event[:event_id],
          'Channel' => event[:channel], 'channel' => event[:channel],
          'Provider' => event[:provider], 'provider' => event[:provider],
          'Computer' => event[:computer], 'computer' => event[:computer],
          'Level' => event[:level], 'level' => event[:level],
          'Message' => event[:message], 'message' => event[:message],
          'Source' => event[:source], 'source' => event[:source],
          'timestamp' => event[:timestamp]
        }
      end

      def logsource_match?(logsource, event)
        return true unless logsource.is_a?(Hash)
        product = safe_text(logsource['product']).strip.downcase
        service = safe_text(logsource['service']).strip.downcase
        return false unless product.empty? || event[:source].to_s.downcase == product
        return false unless service.empty? || event[:channel].to_s.downcase == service || event[:channel].to_s.downcase.include?(service)
        true
      end

      # ------------------------- FIM -------------------------

      def fim_status
        return sanitize(status: 'unavailable', reason: 'baseline_missing',
                        baseline_file: FIM_FILE, simulated: false) unless File.file?(FIM_FILE)
        data = read_json(FIM_FILE, {})
        entries = data['paths'] || {}
        sanitize(status: 'completed', baseline_file: FIM_FILE,
                 path_count: entries.length, captured_at: data['captured_at'],
                 paths: entries.keys.sort, simulated: false)
      rescue => e
        error(e)
      end

      def fim_baseline(paths:)
        items = normalize_paths(paths)
        return items if items[:status] != 'completed'

        captured = items[:paths].map do |path|
          stat = File.stat(path)
          {
            'sha256' => Digest::SHA256.file(path).hexdigest,
            'size' => stat.size,
            'mtime' => stat.mtime.utc.iso8601,
            'mode' => format('%o', stat.mode & 07777),
            'captured_at' => Time.now.utc.iso8601
          }
        end
        data = { 'captured_at' => Time.now.utc.iso8601, 'paths' => items[:paths].zip(captured).to_h }
        write_json(FIM_FILE, data)
        audit('fim_baseline_created', { count: items[:paths].length })
        sanitize(status: 'completed', baseline_file: FIM_FILE,
                 captured_at: data['captured_at'], path_count: items[:paths].length,
                 paths: items[:paths], simulated: false,
                 note: 'Yalnızca yol, boyut, değişiklik zamanı, mod ve SHA256 saklanır; dosya içeriği döndürülmez.')
      rescue => e
        error(e)
      end

      def fim_check(paths:)
        unless File.file?(FIM_FILE)
          return sanitize(status: 'not_evaluated', reason: 'baseline_missing',
                          baseline_file: FIM_FILE, simulated: false,
                          note: 'Önce gerçek dosyalarla baseline alın; yoksa "değişiklik yok" denmez.')
        end
        items = normalize_paths(paths)
        return items if items[:status] != 'completed'
        baseline = read_json(FIM_FILE, {})['paths'] || {}

        rows = items[:paths].map do |path|
          old = baseline[path]
          if old.nil?
            { path: path, status: 'not_in_baseline', detail: 'Bu yol baseline içinde yok.' }
          elsif !File.file?(path)
            { path: path, status: 'deleted', baseline_sha256: old['sha256'] }
          else
            stat = File.stat(path)
            now = Digest::SHA256.file(path).hexdigest
            changed = now != old['sha256'].to_s
            {
              path: path,
              status: changed ? 'modified' : 'unchanged',
              baseline_sha256: old['sha256'], current_sha256: now,
              size: stat.size, mtime: stat.mtime.utc.iso8601
            }
          end
        end
        audit('fim_check', { count: rows.length, changed: rows.count { |r| r[:status] == 'modified' } })
        sanitize(status: 'completed', baseline_captured_at: read_json(FIM_FILE, {})['captured_at'],
                 checked: rows.length, changed_count: rows.count { |r| r[:status] == 'modified' },
                 deleted_count: rows.count { |r| r[:status] == 'deleted' },
                 results: rows, simulated: false)
      rescue => e
        error(e)
      end

      def normalize_paths(paths)
        list = Array(paths).map { |p| text(p, 500).strip }.reject(&:empty?).uniq.first(MAX_PATHS)
        return err('no_valid_paths') if list.empty?
        valid = list.select do |p|
          absolute = p.start_with?(File::SEPARATOR) || p.match?(/\A[A-Za-z]:\//)
          absolute && File.file?(p) && !p.include?("\0")
        end
        return err('no_valid_paths', detail: 'Mutlak yol ve mevcut bir dosya gerekir; dizinler kabul edilmez.') if valid.empty?
        sanitize(status: 'completed', paths: valid)
      end

      # ------------------------- CIS-ALIGNED -------------------------

      def cis_policy_status
        return sanitize(status: 'unavailable', reason: 'cis_policy_missing',
                        policy_file: POLICY_FILE, simulated: false,
                        note: 'Politika olmadan uyum hükmü verilmez; yalnızca gerçek gözlemler gösterilir.') unless File.file?(POLICY_FILE)
        policy = read_json(POLICY_FILE, {})
        sanitize(status: 'completed', policy_file: POLICY_FILE,
                 profile: policy['profile'], required_pass: Array(policy['required_pass']).length,
                 simulated: false)
      rescue => e
        error(e)
      end

      def cis_result(raw)
        raw ||= {}
        checks = Array(raw['checks'] || raw[:checks])
        policy_state = cis_policy_status
        controls = checks.map.with_index(1) do |check, idx|
          {
            control_id: format('LOCAL-%02d', idx),
            check_id: check['id'] || check[:id],
            title: check['title'] || check[:title],
            observed_status: check['status'] || check[:status],
            verification: check['verification'] || check[:verification],
            severity: check['severity'] || check[:severity]
          }
        end

        if policy_state[:status] != 'completed'
          return sanitize(status: 'completed', simulated: false,
                          source: raw['source'] || raw[:source],
                          profile: raw['profile'] || raw[:profile],
                          platform: raw['platform'] || raw[:platform],
                          observed_status: raw['status'] || raw[:status],
                          controls: controls, policy: policy_state,
                          compliance_verdict: 'not_issued',
                          note: 'Politika dosyası yok; uyum/hazırlık hükmü verilmez. Resmi CIS benchmark sonucu değildir.')
        end

        policy = read_json(POLICY_FILE, {})
        required = Array(policy['required_pass']).map(&:to_s).uniq
        rows = required.map do |id|
          row = checks.find { |c| (c['id'] || c[:id]).to_s == id }
          { check_id: id, status: row ? (row['status'] || row[:status]) : 'not_evaluated',
            evidence: row ? (row['verification'] || row[:verification]) : 'check_not_run' }
        end
        verdict = if rows.empty?
                    'not_issued'
                  elsif rows.any? { |r| r[:status] == 'fail' }
                    'fail'
                  elsif rows.any? { |r| %w[unknown not_evaluated check_not_run].include?(r[:status]) }
                    'not_issued'
                  else
                    'pass'
                  end
        sanitize(status: 'completed', simulated: false,
                 source: raw['source'] || raw[:source],
                 profile: raw['profile'] || raw[:profile],
                 platform: raw['platform'] || raw[:platform],
                 observed_status: raw['status'] || raw[:status],
                 controls: controls, policy: policy_state, required_controls: rows,
                 compliance_verdict: verdict,
                 official_cis_benchmark: false,
                 note: 'Yerel hardening kontrollerinin politika ile karşılaştırmasıdır; resmi CIS benchmark sertifikası değildir.')
      rescue => e
        error(e)
      end

      # ------------------------- HELPERS -------------------------

      def platform
        if RUBY_PLATFORM =~ /mingw|mswin|windows/i
          'windows'
        elsif RUBY_PLATFORM =~ /darwin/i
          'macos'
        else
          'linux'
        end
      end

      def build_event(source:, channel:, timestamp:, event_id:, level:, provider:, computer:, message:, raw: nil)
        stamp = parse_time(timestamp)
        material = [source, channel, event_id, stamp, message].join('|')
        {
          id: Digest::SHA1.hexdigest(material)[0, 16],
          source: source, channel: channel,
          timestamp: stamp, event_id: event_id, level: level,
          provider: provider, computer: computer,
          message: clip(message, 600),
          raw_present: !raw.nil?
        }
      end

      def parse_windows_block(block, channel)
        lines = safe_text(block).gsub("\r\n", "\n").gsub("\r", "\n").lines.map(&:strip)
        get = lambda do |key|
          line = lines.find { |l| l.start_with?(key) }
          line ? line.split(':', 2)[1].to_s.strip : nil
        end
        stamp = get.call('TimeGenerated') || get.call('TimeCreated') || get.call('Date')
        desc_index = lines.index { |l| l.start_with?('Description:') }
        message = if desc_index
                    lines[(desc_index + 1)..-1].reject(&:empty?).join(' | ')
                  else
                    lines.reject(&:empty?).last(6).join(' | ')
                  end
        build_event(source: 'windows', channel: channel, timestamp: stamp,
                    event_id: get.call('Event ID') || get.call('EventID'),
                    level: get.call('Level'), provider: get.call('Provider') || get.call('SourceName'),
                    computer: get.call('ComputerName') || get.call('Computer'),
                    message: message, raw: block)
      end

      def parse_syslog_line(line, channel)
        stamp = line[/\A[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}/]
        proc_name = line[/:\s([^\[:]+)(?:\[\d+\])?:/, 1]
        build_event(source: channel == 'journal' ? 'journal' : 'linux',
                    channel: channel, timestamp: stamp,
                    event_id: nil, level: nil, provider: proc_name,
                    computer: nil, message: line, raw: line)
      end

      def parse_time(value)
        return nil if value.nil? || value.to_s.strip.empty?
        (Time.parse(value.to_s) rescue nil)&.utc&.iso8601
      end

      def event_text(event)
        [event[:event_id], event[:channel], event[:message], event[:provider]].compact.join(' ')
      end

      def run_capture(*args, timeout: 20)
        Timeout.timeout(timeout) { Open3.capture3(*args) }
      rescue Timeout::Error
        ['', 'command_timeout', 124]
      rescue => e
        ['', safe_text(e.message), 127]
      end

      def safe_text(value)
        str = value.to_s.dup
        return str if str.valid_encoding? && str.encoding == Encoding::UTF_8
        return str.encode(Encoding::UTF_8) if str.valid_encoding?
        if platform == 'windows'
          # wevtutil çıktısı Windows-1254 (ISO-8859-9) gelir. CP857/CP850
          # aynı baytları "²", "■" gibi yanlış karaktere çeviriyordu.
          # Önce doğru yerel kod sayfasını dene; tanımsız bayt varsa DOS
          # kod sayfalarına düş.
          %w[CP1254 ISO-8859-9 CP857 CP850].each do |enc|
            begin
              converted = str.dup.force_encoding(enc).encode(Encoding::UTF_8).delete("\0")
              return converted if converted.valid_encoding?
            rescue
              next
            end
          end
        end
        str.force_encoding(Encoding::UTF_8).encode(Encoding::UTF_8, invalid: :replace, undef: :replace, replace: '?').delete("\0")
      rescue
        value.to_s.b.gsub(/[^\x20-\x7E\r\n\t]/, '?').force_encoding(Encoding::UTF_8)
      end

      def text(value, limit)
        safe_text(value)[0, limit]
      end

      def clip(value, limit = 1200)
        safe_text(value).gsub("\r\n", "\n")[0, limit]
      end

      def sanitize(value)
        case value
        when Hash then value.each_with_object({}) { |(k, v), h| h[k] = sanitize(v) }
        when Array then value.map { |v| sanitize(v) }
        when String then clip(value, 4000)
        else value
        end
      end

      def load_yaml(text)
        YAML.safe_load(text, permitted_classes: [], aliases: false)
      rescue ArgumentError
        YAML.safe_load(text, [], [], false)
      end

      def read_json(path, default)
        return default unless File.file?(path)
        parsed = JSON.parse(File.read(path)) rescue nil
        parsed.is_a?(Hash) ? parsed : default
      end

      def write_json(path, data)
        FileUtils.mkdir_p(File.dirname(path))
        tmp = "#{path}.#{SecureRandom.hex(4)}.tmp"
        File.open(tmp, 'w', 0600) { |f| f.write(JSON.pretty_generate(data)) }
        File.rename(tmp, path)
      end

      def audit(action, result)
        return unless File.dirname(AUDIT_LOG)
        FileUtils.mkdir_p(File.dirname(AUDIT_LOG))
        row = {
          timestamp: Time.now.utc.iso8601, event: action, target: '127.0.0.1',
          task_id: nil, operator: 'ANONYMOUS', engagement: 'local-development-verification',
          scope_authorized: true, result: result
        }
        File.open(AUDIT_LOG, 'a') { |f| f.puts(JSON.generate(row)) }
      rescue
        nil
      end

      def err(reason, extra = {})
        { status: 'error', ok: false, reason: reason, simulated: false }.merge(extra)
      end

      def error(exc)
        err(exc.class.to_s, message: clip(exc.message, 240))
      end
    end

    # Sigma condition evaluator. No eval, no arbitrary code: identifiers refer
    # only to detection sets in the rule YAML.
    class SigmaCondition
      TOKEN = /\(|\)|\b(?:and|or|not|of|all)\b|\b\d+\b|[A-Za-z_][A-Za-z0-9_*]*/.freeze

      def initialize(condition)
        @tokens = condition.to_s.scan(TOKEN).map(&:downcase)
        @pos = 0
      end

      def validate!(detection)
        return if @tokens.empty?
        value = parse_or(detection)
        raise ArgumentError, 'unconsumed_tokens' if @pos < @tokens.length
        raise ArgumentError, 'empty_expression' if value.nil?
      end

      def match?(fields, detection)
        @fields = fields
        return false if @tokens.empty?
        @pos = 0
        value = parse_or(detection)
        return false if @pos < @tokens.length
        !!value
      rescue
        false
      end

      private

      def peek
        @tokens[@pos]
      end

      def take
        tok = peek
        @pos += 1
        tok
      end

      def parse_or(detection)
        left = parse_and(detection)
        while peek == 'or'
          take
          right = parse_and(detection)
          left = !!left || !!right
        end
        left
      end

      def parse_and(detection)
        left = parse_unary(detection)
        while peek == 'and'
          take
          right = parse_unary(detection)
          left = !!left && !!right
        end
        left
      end

      def parse_unary(detection)
        if peek == 'not'
          take
          return !parse_unary(detection)
        end
        parse_primary(detection)
      end

      def parse_primary(detection)
        if peek == '('
          take
          value = parse_or(detection)
          raise ArgumentError, 'missing_close_paren' unless take == ')'
          return value
        end

        first = take
        if first == 'all' && peek == 'of'
          take
          pattern = take.to_s
          sets = matching_sets(detection, pattern)
          raise ArgumentError, 'empty_set_pattern' if sets.empty?
          return sets.all? { |name| set_matches?(detection[name], @fields) }
        end
        if first =~ /\A\d+\z/ && peek == 'of'
          take
          pattern = take.to_s
          sets = matching_sets(detection, pattern)
          needed = first.to_i
          raise ArgumentError, 'invalid_of_count' if needed < 1 || needed > sets.length
          return sets.count { |name| set_matches?(detection[name], @fields) } >= needed
        end
        raise ArgumentError, 'unknown_condition_token' unless detection.key?(first)
        set_matches?(detection[first], @fields)
      end

      def matching_sets(detection, pattern)
        regex = Regexp.new("\\A#{Regexp.escape(pattern).gsub('\\*', '.*')}\\z", Regexp::IGNORECASE)
        detection.keys.map(&:to_s).select { |k| k.match?(regex) }
      end

      def set_matches?(set, fields)
        return false unless set.is_a?(Hash)
        return false if @fields.nil?
        set.all? do |key, expected|
          field_match?(key.to_s, expected, @fields)
        end
      end

      def field_match?(key, expected, fields)
        name, *mods = key.split('|')
        value = fields[name]
        modifiers = mods.map(&:downcase)
        values = expected.is_a?(Array) ? expected : [expected]

        if modifiers.include?('re')
          return values.any? do |pattern|
            rx = Regexp.new(pattern.to_s, Regexp::IGNORECASE) rescue nil
            rx && value.to_s.match?(rx)
          end
        end

        values.any? do |want|
          got = value.nil? ? nil : value.to_s.downcase
          target = want.to_s.downcase
          if modifiers.include?('contains')
            got && got.include?(target)
          elsif modifiers.include?('startswith')
            got && got.start_with?(target)
          elsif modifiers.include?('endswith')
            got && got.end_with?(target)
          elsif target.include?('*')
            got && got.match?(Regexp.new("\\A#{Regexp.escape(target).gsub('\\*', '.*')}\\z"))
          else
            !got.nil? && got == target
          end
        end
      end

      public

      def with_fields(fields)
        @fields = fields
        self
      end

      def match_with(fields, detection)
        @fields = fields
        match?(fields, detection)
      end
    end
  end
end
