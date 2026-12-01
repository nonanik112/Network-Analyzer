# lib/network_analyzer/sast_audit_engine.rb
# SAST / Dependency Audit — gerçek araç çıktıları, fail-closed.
#
# Kurallar:
# - Uydurma bulgu/CVE/temizlik iddiası yok.
# - Araç yoksa/çalışmazsa/çıktı parse edilemezse unavailable/error döner.
# - Brakeman bu repo Rails değilken sadece `--force` ile çalıştırılır; bulgular
#   "rails_heuristic_non_rails" olarak işaretlenir, doğrulanmış güvenlik açığı
#   ilan edilmez.
# - RuboCop Security yalnızca Security cop'larından gerçek offense döndürür;
#   parser/config hatası security bulgusu sayılmaz.
# - bundle-audit yalnızca Gemfile.lock + ruby-advisory-db gerçek çıktısıdır.

require 'json'
require 'open3'
require 'fileutils'
require 'tmpdir'
require 'securerandom'
require 'time'
require 'rbconfig'

module NetworkAnalyzer
  module SastAuditEngine
    ROOT = File.expand_path('../..', __dir__)
    MAX_FINDINGS = 500
    MAX_TEXT = 4000
    CMD_TIMEOUT = 180

    @mutex = Mutex.new

    class << self
      def status
        tools = {
          bundle_audit: tool_version('bundle-audit', ['bundle-audit'], gem_name: 'bundler-audit', exe: 'bundle-audit'),
          brakeman: tool_version('brakeman', ['brakeman'], gem_name: 'brakeman', exe: 'brakeman'),
          rubocop: tool_version('rubocop', ['rubocop'], gem_name: 'rubocop', exe: 'rubocop')
        }
        sanitize(
          status: 'available',
          simulated: false,
          root: ROOT,
          gemfile: File.file?(File.join(ROOT, 'Gemfile')),
          gemfile_lock: File.file?(File.join(ROOT, 'Gemfile.lock')),
          tools: tools,
          diagnostics: {
            windows: windows?,
            ruby: RbConfig.ruby.to_s,
            ruby_version: RUBY_VERSION,
            bindir: RbConfig::CONFIG['bindir'].to_s,
            gem_bindir: begin
              defined?(Gem) && Gem.respond_to?(:bindir) ? Gem.bindir.to_s : nil
            rescue StandardError
              nil
            end,
            system_root: ENV['SystemRoot'] || ENV['WINDIR'],
            path_present: !ENV['PATH'].to_s.strip.empty?,
            path_dirs: ENV['PATH'].to_s.split(File::PATH_SEPARATOR).reject(&:empty?).first(20)
          },
          note: 'Araç çıktıları ham kanıttır; "temiz" sonucu yalnızca ilgili aracın kapsamı için geçerlidir, genel güvenlik garantisi değildir.'
        )
      rescue => e
        error(e)
      end

      def scan(input = {})
        input ||= {}
        requested = Array(input['tools'] || input[:tools]).map { |v| safe_text(v, 40).strip.downcase }.reject(&:empty?)
        requested = %w[bundle_audit brakeman rubocop_security] if requested.empty?

        results = {}
        requested.each do |tool|
          results[tool] = case tool
                          when 'bundle_audit', 'bundler_audit', 'dependency', 'deps' then run_bundle_audit
                          when 'brakeman', 'sast_brakeman' then run_brakeman
                          when 'rubocop', 'sast_rubocop', 'rubocop_security' then run_rubocop_security
                          else { status: 'error', reason: 'unknown_tool', tool: tool, simulated: false }
                          end
        end

        findings = []
        results.each_value do |r|
          next unless r.is_a?(Hash)
          Array(r[:findings] || r['findings']).each { |f| findings << f if f.is_a?(Hash) }
        end

        counts = summarize(findings)
        statuses = results.values.map { |r| r.is_a?(Hash) ? (r[:status] || r['status']).to_s : 'error' }
        overall = if statuses.all? { |s| s == 'completed' }
                    'completed'
                  elsif statuses.any? { |s| s == 'completed' }
                    'partial'
                  elsif statuses.all? { |s| s == 'unavailable' }
                    'unavailable'
                  else
                    'error'
                  end

        sanitize(
          status: overall,
          simulated: false,
          generated_at: Time.now.utc.iso8601,
          requested_tools: requested,
          tools: results,
          findings_total: findings.length,
          severity_counts: counts,
          note: overall == 'completed' ? 'Tamamlanan araçlarda gerçek bulgu yoksa bu yalnızca o araçların kapsamı içindir.' : 'Bazı araçlar tamamlanmadı; eksik kapsamı "temiz" sayma.'
        )
      rescue => e
        error(e)
      end

      # ------------------------- BUNDLE-AUDIT -------------------------

      def run_bundle_audit
        lock = File.join(ROOT, 'Gemfile.lock')
        return unavailable('bundle_audit', 'gemfile_lock_missing', lock) unless File.file?(lock)

        ver = tool_version('bundle-audit', ['bundle-audit'], gem_name: 'bundler-audit', exe: 'bundle-audit')
        return unavailable('bundle_audit', 'tool_not_installed', ver[:attempts]) unless ver[:installed]

        cmd = Array(ver[:launcher]) + ['check', '--format', 'json']
        out, err, status, timed_out = capture(cmd, cwd: ROOT)
        return timeout_result('bundle_audit', ver, out, err) if timed_out

        parsed = parse_json_loose(out)
        unless parsed.is_a?(Hash)
          return tool_error('bundle_audit', 'json_parse_failed', ver, out, err, status)
        end

        raw = Array(parsed['results'])
        findings = raw.first(MAX_FINDINGS).map do |r|
          gem = r['gem'] || {}
          adv = r['advisory'] || {}
          {
            source: 'bundle_audit',
            type: safe_text(r['type'], 60),
            severity: normalize_severity(adv['criticality']),
            gem: safe_text(gem['name'], 120),
            version: safe_text(gem['version'], 60),
            id: safe_text(adv['id'] || adv['cve'] || adv['ghsa'], 120),
            ghsa: safe_text(adv['ghsa'], 120),
            cve: safe_text(adv['cve'], 120),
            title: safe_text(adv['title'], 300),
            url: safe_text(adv['url'], 500),
            patched_versions: Array(adv['patched_versions']).map { |v| safe_text(v, 120) },
            unaffected_versions: Array(adv['unaffected_versions']).map { |v| safe_text(v, 120) },
            cvss_v3: adv['cvss_v3'],
            date: safe_text(adv['date'], 40)
          }
        end

        # bundle-audit exit 1 can mean vulnerabilities found; that's not a tool failure.
        ok = status.success? || status.exitstatus == 1
        return tool_error('bundle_audit', 'command_failed', ver, out, err, status) unless ok

        {
          status: 'completed',
          tool: 'bundle_audit',
          version: ver[:version],
          simulated: false,
          scope: 'Gemfile.lock dependency advisories (ruby-advisory-db)',
          exitstatus: status.exitstatus,
          findings_count: findings.length,
          findings: findings,
          raw_results_count: raw.length,
          truncated: raw.length > MAX_FINDINGS,
          note: 'Sadece bilinen advisory eşleşmeleridir; advisory olmayan güvenlik sorunlarını dışlamaz.'
        }
      rescue => e
        { status: 'error', tool: 'bundle_audit', reason: e.class.to_s, message: safe_text(e.message, 240), simulated: false }
      end

      # ------------------------- BRAKEMAN -------------------------

      def run_brakeman
        ver = tool_version('brakeman', ['brakeman'], gem_name: 'brakeman', exe: 'brakeman')
        return unavailable('brakeman', 'tool_not_installed', ver[:attempts]) unless ver[:installed]

        Dir.mktmpdir('netanalyzer-brakeman-') do |dir|
          out_path = File.join(dir, 'brakeman.json')
          cmd = Array(ver[:launcher]) + ['-q', '-f', 'json', '--force', '--no-pager', '-p', ROOT, '-o', out_path]
          out, err, status, timed_out = capture(cmd, cwd: ROOT)
          return timeout_result('brakeman', ver, out, err) if timed_out

          raw = File.file?(out_path) ? File.binread(out_path) : out.to_s
          parsed = parse_json_loose(raw)
          unless parsed.is_a?(Hash)
            return tool_error('brakeman', 'json_parse_failed', ver, raw, err, status)
          end

          warnings = Array(parsed['warnings'])
          errors = Array(parsed['errors'])
          findings = warnings.first(MAX_FINDINGS).map do |w|
            {
              source: 'brakeman',
              type: 'sast_warning',
              severity: normalize_brakeman_confidence(w['confidence']),
              warning_type: safe_text(w['warning_type'], 120),
              warning_code: w['warning_code'],
              confidence: safe_text(w['confidence'], 40),
              file: safe_text(w['file'], 260),
              line: w['line'],
              message: safe_text(w['message'], 500),
              link: safe_text(w['link'], 500),
              code: safe_text(w['code'], 300),
              applicability: 'rails_heuristic_non_rails',
              confirmed: false
            }
          end

          {
            status: 'completed',
            tool: 'brakeman',
            version: ver[:version],
            simulated: false,
            scope: 'Brakeman static scan with --force on non-Rails repository',
            applicability: 'rails_heuristic_non_rails',
            exitstatus: status.exitstatus,
            findings_count: findings.length,
            findings: findings,
            raw_warnings_count: warnings.length,
            errors: errors.first(20).map { |e| safe_text(e.to_s, 300) },
            truncated: warnings.length > MAX_FINDINGS,
            note: 'Bu repo Rails uygulaması değildir; Brakeman bulguları heuristic/static uyarıdır, otomatik olarak doğrulanmış zafiyet sayılmaz.'
          }
        end
      rescue => e
        { status: 'error', tool: 'brakeman', reason: e.class.to_s, message: safe_text(e.message, 240), simulated: false }
      end

      # ------------------------- RUBOCOP SECURITY -------------------------

      def run_rubocop_security
        ver = tool_version('rubocop', ['rubocop'], gem_name: 'rubocop', exe: 'rubocop')
        return unavailable('rubocop_security', 'tool_not_installed', ver[:attempts]) unless ver[:installed]

        Dir.mktmpdir('netanalyzer-rubocop-') do |dir|
          cfg = File.join(dir, 'rubocop.yml')
          target_ruby = RUBY_VERSION.split('.').first(2).join('.')
          File.write(cfg, <<~YAML)
            AllCops:
              TargetRubyVersion: #{target_ruby}
              NewCops: disable
              SuggestExtensions: false
          YAML

          cmd = Array(ver[:launcher]) + ['--config', cfg, '--format', 'json', '--only', 'Security', '--force-exclusion', ROOT]
          out, err, status, timed_out = capture(cmd, cwd: ROOT)
          return timeout_result('rubocop_security', ver, out, err) if timed_out

          parsed = parse_json_loose(out)
          unless parsed.is_a?(Hash)
            return tool_error('rubocop_security', 'json_parse_failed', ver, out, err, status)
          end

          files = Array(parsed['files'])
          offenses = []
          files.each do |f|
            path = safe_text(f['path'], 260)
            Array(f['offenses']).each do |o|
              offenses << {
                source: 'rubocop_security',
                type: 'security_cop_offense',
                severity: normalize_rubocop_severity(o['severity']),
                cop_name: safe_text(o['cop_name'], 120),
                message: safe_text(o['message'], 400),
                file: path,
                line: o.dig('location', 'start_line') || o.dig('location', 'line'),
                column: o.dig('location', 'start_column') || o.dig('location', 'column'),
                corrected: o['corrected'] == true,
                correctable: o['correctable'] == true
              }
            end
          end

          syntax_errors = offenses.select { |o| o[:cop_name] == 'Lint/Syntax' || o[:cop_name].to_s.empty? && o[:severity] == 'fatal' }
          real = offenses.reject { |o| o[:cop_name] == 'Lint/Syntax' || o[:severity] == 'fatal' }

          if !syntax_errors.empty? && real.empty?
            return {
              status: 'error',
              tool: 'rubocop_security',
              version: ver[:version],
              simulated: false,
              reason: 'parser_or_config_error',
              message: 'RuboCop çıktısı Security offense yerine parser/config hatası içeriyor; bu güvenlik bulgusu sayılmaz.',
              syntax_errors: syntax_errors.first(20),
              exitstatus: status.exitstatus
            }
          end

          {
            status: 'completed',
            tool: 'rubocop_security',
            version: ver[:version],
            simulated: false,
            scope: 'RuboCop Security cops only',
            exitstatus: status.exitstatus,
            findings_count: real.length,
            findings: real.first(MAX_FINDINGS),
            syntax_errors: syntax_errors.first(20),
            raw_offense_count: offenses.length,
            summary: parsed['summary'],
            truncated: real.length > MAX_FINDINGS,
            note: 'Yalnızca RuboCop Security cop kapsamı; tüm güvenlik sınıflarını kapsamaz.'
          }
        end
      rescue => e
        { status: 'error', tool: 'rubocop_security', reason: e.class.to_s, message: safe_text(e.message, 240), simulated: false }
      end

      # ------------------------- HELPERS -------------------------

      def tool_version(name, base_cmd, gem_name: nil, exe: nil)
        launchers = candidate_launchers(base_cmd, gem_name: gem_name, exe: exe || name)
        attempts = []
        launchers.uniq.first(12).each do |launcher|
          test_cmd = Array(launcher) + ['--version']
          out, err, status, timed_out = capture(test_cmd, cwd: ROOT, timeout: 20)
          ok = status&.success? && !timed_out
          text = normalize_text(out).lines.map(&:strip).reject(&:empty?).first.to_s
          attempts << {
            command: test_cmd,
            ok: ok,
            exitstatus: status.respond_to?(:exitstatus) ? status.exitstatus : nil,
            stdout: safe_text(text, 160),
            stderr: safe_text(normalize_text(err), 240)
          }
          next unless ok
          return {
            name: name, installed: true, version: safe_text(text, 120),
            simulated: false, launcher: Array(launcher), command: test_cmd,
            attempts: attempts
          }
        end
        { name: name, installed: false, simulated: false, launcher: nil, attempts: attempts }
      rescue => e
        { name: name, installed: false, simulated: false, reason: e.class.to_s,
          message: safe_text(e.message, 240), launcher: nil, attempts: [] }
      end

      def candidate_launchers(base_cmd, gem_name: nil, exe: nil)
        base = Array(base_cmd).map(&:to_s)
        name = exe || File.basename(base.first.to_s)
        cands = [base]

        resolved = resolve_windows_command(base)
        cands << resolved if resolved && resolved != base

        if windows?
          cmd_exe = File.join(ENV['SystemRoot'] || ENV['WINDIR'] || 'C:\\Windows', 'System32', 'cmd.exe')
          if File.file?(cmd_exe)
            cands << [cmd_exe, '/c'] + resolved
            cands << [cmd_exe, '/c'] + base if resolved == base
          end
        end

        if defined?(Gem) && gem_name
          begin
            spec = Gem::Specification.find_by_name(gem_name)
            bin = spec.bin_file(name)
            cands << [RbConfig.ruby, bin] if bin && File.file?(bin)
          rescue StandardError, LoadError
            nil
          end
        end

        # Last resort: ruby -S (uses PATH/gem bin)
        cands << [RbConfig.ruby, '-S', name]

        cands.map { |c| Array(c).map(&:to_s) }.uniq
      rescue StandardError, LoadError
        [Array(base_cmd).map(&:to_s)]
      end

      def capture(cmd, cwd:, timeout: CMD_TIMEOUT)
        out = +''
        err = +''
        status = nil
        timed_out = false
        cmd = Array(cmd).map(&:to_s)
        # Dashboard Bundler altında çalışabilir. Çocuk süreçte RUBYOPT=-rbundler/setup
        # kalırsa Gemfile dışındaki araçlar (bundle-audit/brakeman/rubocop) reddedilir.
        # Bu yüzden araçları Bundler dışı ortamda çalıştırıyoruz.
        clean_env = {
          'RUBYOPT' => nil, 'RUBYLIB' => nil,
          'BUNDLE_GEMFILE' => nil, 'BUNDLE_BIN_PATH' => nil,
          'BUNDLER_VERSION' => nil, 'BUNDLE_PATH' => nil,
          'BUNDLE_APP_CONFIG' => nil, 'BUNDLE_WITHOUT' => nil,
          'BUNDLE_FROZEN' => nil, 'BUNDLE_DEPLOYMENT' => nil
        }
        run = lambda do
          Open3.popen3(clean_env, *cmd, chdir: cwd) do |stdin, stdout, stderr, wait_thr|
            stdin.close
            out_t = Thread.new { stdout.read }
            err_t = Thread.new { stderr.read }
            if wait_thr.join(timeout)
              status = wait_thr.value
            else
              timed_out = true
              terminate_process(wait_thr.pid)
              wait_thr.join(5)
              status = wait_thr.value rescue nil
            end
            out = out_t.value.to_s
            err = err_t.value.to_s
          end
        end
        if defined?(Bundler) && Bundler.respond_to?(:with_unbundled_env)
          Bundler.with_unbundled_env { run.call }
        else
          run.call
        end
        status ||= Struct.new(:success?, :exitstatus).new(false, 1)
        [out, err, status, timed_out]
      rescue => e
        [+'', e.message.to_s, Struct.new(:success?, :exitstatus).new(false, 1), false]
      end

      def windows?
        !!(RbConfig::CONFIG['host_os'].to_s =~ /mswin|mingw|cygwin/i)
      end

      def resolve_windows_command(cmd)
        return cmd unless windows?
        cmd = Array(cmd).map(&:to_s)
        exe = cmd.first.to_s
        return cmd if exe.empty? || exe.include?('/') || exe.include?('\\')

        if exe.end_with?('.cmd', '.bat', '.exe')
          return cmd if File.file?(exe)
        end

        candidates = []
        where_exe = File.join(ENV['SystemRoot'] || ENV['WINDIR'] || 'C:\\Windows', 'System32', 'where.exe')
        if File.file?(where_exe)
          begin
            out, _err, st = Open3.capture3(where_exe, exe)
            if st.success?
              normalize_text(out).lines.map(&:strip).each do |l|
                candidates << l if l.end_with?('.cmd', '.bat', '.exe') && File.file?(l)
              end
            end
          rescue StandardError
            nil
          end
        end

        bindirs = []
        bindirs << RbConfig::CONFIG['bindir'].to_s
        begin
          bindirs << Gem.bindir if defined?(Gem) && Gem.respond_to?(:bindir)
        rescue StandardError
          nil
        end
        bindirs << File.join(RbConfig::CONFIG['prefix'].to_s, 'bin')
        bindirs.select! { |d| !d.empty? && Dir.exist?(d) }
        bindirs.uniq.each do |dir|
          %w[.cmd .bat .exe].each do |ext|
            p = File.join(dir, "#{exe}#{ext}")
            candidates << p if File.file?(p)
          end
        end

        cand = candidates.find { |p| p.end_with?('.cmd', '.bat') } || candidates.first
        cand ? [cand] + cmd[1..] : cmd
      rescue
        cmd
      end

      def terminate_process(pid)
        Process.kill('TERM', pid) rescue nil
        sleep 0.2
        Process.kill('KILL', pid) rescue nil
      rescue
        nil
      end

      def parse_json_loose(raw)
        text = normalize_text(raw).strip
        return nil if text.empty?
        # Some Windows tools emit noise before JSON.
        first = text.index('{')
        last = text.rindex('}')
        return JSON.parse(text[first..last]) if first && last && last >= first
        JSON.parse(text)
      rescue
        nil
      end

      def normalize_text(raw)
        s = raw.to_s.dup
        if s.encoding == Encoding::UTF_16LE || s.start_with?("\xFF\xFE".b)
          s = s.force_encoding(Encoding::UTF_16LE).encode(Encoding::UTF_8, invalid: :replace, undef: :replace, replace: '?')
        elsif s.encoding == Encoding::UTF_16BE || s.start_with?("\xFE\xFF".b)
          s = s.force_encoding(Encoding::UTF_16BE).encode(Encoding::UTF_8, invalid: :replace, undef: :replace, replace: '?')
        else
          s = s.encode(Encoding::UTF_8, invalid: :replace, undef: :replace, replace: '?') unless s.encoding == Encoding::UTF_8
        end
        s.gsub(/\A\uFEFF/, '').delete("\0")
      rescue
        raw.to_s.b.gsub(/[\x00-\x08\x0B\x0C\x0E-\x1F]/, '?').force_encoding(Encoding::UTF_8)
      end

      def normalize_severity(value)
        v = safe_text(value, 30).strip.downcase
        return 'critical' if v == 'critical'
        return 'high' if v == 'high'
        return 'medium' if %w[medium moderate].include?(v)
        return 'low' if v == 'low'
        return 'info' if %w[info informational].include?(v)
        'unknown'
      end

      def normalize_brakeman_confidence(value)
        case safe_text(value, 20).strip.downcase
        when 'high' then 'high'
        when 'medium' then 'medium'
        when 'weak' then 'low'
        else 'unknown'
        end
      end

      def normalize_rubocop_severity(value)
        case safe_text(value, 20).strip.downcase
        when 'fatal', 'error' then 'high'
        when 'warning' then 'medium'
        when 'convention', 'refactor', 'info' then 'low'
        else 'unknown'
        end
      end

      def summarize(findings)
        counts = { 'critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0, 'info' => 0, 'unknown' => 0 }
        findings.each do |f|
          sev = normalize_severity(f[:severity] || f['severity'])
          counts[sev] = counts.fetch(sev, 0) + 1
        end
        counts
      end

      def unavailable(tool, reason, detail = nil)
        { status: 'unavailable', tool: tool, reason: reason, detail: detail, simulated: false,
          note: 'Araç/kanıt yok; "temiz" veya "bulgu yok" denmez.' }
      end

      def timeout_result(tool, ver, out, err)
        { status: 'error', tool: tool, reason: 'timeout', version: ver[:version], simulated: false,
          stdout: safe_text(out, 500), stderr: safe_text(err, 500) }
      end

      def tool_error(tool, reason, ver, out, err, status)
        {
          status: 'error', tool: tool, reason: reason, version: ver[:version], simulated: false,
          exitstatus: status.respond_to?(:exitstatus) ? status.exitstatus : nil,
          stdout: safe_text(out, 800), stderr: safe_text(err, 800)
        }
      end

      def safe_text(value, max = MAX_TEXT)
        s = normalize_text(value)
        s = s[0, max] if s.length > max
        s
      end

      def sanitize(value)
        case value
        when Hash then value.each_with_object({}) { |(k, v), h| h[k.is_a?(Symbol) ? k : k] = sanitize(v) }
        when Array then value.map { |v| sanitize(v) }
        when String then safe_text(value)
        when Symbol then value.to_s
        else value
        end
      end

      def error(e)
        { status: 'error', reason: e.class.to_s, message: safe_text(e.message, 240), simulated: false }
      end
    end
  end
end
