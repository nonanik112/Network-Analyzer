# lib/network_analyzer/shannon_runner.rb
#
# Keygraph Shannon (https://github.com/KeygraphHQ/shannon) için Ruby
# entegrasyonu. Shannon Node.js 22+ ve Docker ile çalışan, AGPL-3.0 lisanslı
# harici bir AI pentester CLI'sıdır; bu modül onu ayrı bir süreç olarak
# başlatır, çıktısını akıtır ve SARIF raporunu yerel bulgulara dönüştürür.
#
# Güvenlik kapıları:
#   - Açık onay: body["authorized"] == true ve body["consent"] == true
#   - Hedef kapsamı: AuthzScope tarafından "exploit" eylemi için yetkili olmalı
#   - AI sağlayıcı anahtarı yalnızca sunucu ortamından okunur; API'den alınmaz
#   - Repo yolu gerçek bir dizin olmalıdır
# Hiçbir zaman sahte bulgu veya sahte başarı üretilmez.
require 'open3'
require 'json'
require 'uri'
require 'timeout'
require 'time'
require 'fileutils'
require 'securerandom'
require_relative 'executable_finder'
require_relative 'authz_scope'

module NetworkAnalyzer
  module ShannonRunner
    WINDOWS = !!(RUBY_PLATFORM =~ /win32|mingw|mswin/)
    MIN_NODE_MAJOR = 22
    MAX_OUTPUT_CHARS = 200_000
    MAX_SARIF_BYTES = 20 * 1024 * 1024
    MAX_ARTIFACTS = 200
    PROVIDER_ENV_KEYS = %w[
      ANTHROPIC_API_KEY OPENAI_API_KEY XAI_API_KEY OPENROUTER_API_KEY
      LITELLM_API_KEY GEMINI_API_KEY GOOGLE_API_KEY AWS_ACCESS_KEY_ID
      OPENAI_BASE_URL ANTHROPIC_BASE_URL
    ].freeze

    class << self
      # ── Ortam / gereksinim tespiti ───────────────────────────────────
      def status(force: false)
        if !force && @cache && (Time.now - @cache_at) < 10
          return @cache
        end
        node_path = executable('node')
        npx_path = executable('npx')
        docker_path = executable('docker')
        node_ver = node_path ? probe_version(node_path, '--version') : nil
        node_major = node_ver.to_s[/v?(\d+)\./, 1]&.to_i
        docker_ver = docker_path ? probe_version(docker_path, '--version') : nil
        docker_server = docker_path ? probe_docker_server(docker_path) : nil
        creds = visible_credential_env
        node_ok = !node_path.nil? && node_major.to_i >= MIN_NODE_MAJOR
        npx_ok = !npx_path.nil?
        docker_ok = !docker_path.nil? && !docker_server.nil?
        platform_ready = node_ok && npx_ok && docker_ok
        credentials_ready = !creds.empty?

        missing = []
        missing << 'node (>= 22)' unless node_ok
        missing << 'npx' unless npx_ok
        missing << (docker_path ? 'docker daemon' : 'docker') unless docker_ok
        missing << 'AI sağlayıcı ortam değişkeni (örn. ANTHROPIC_API_KEY)' unless credentials_ready

        result = {
          tool: 'shannon',
          name: 'Shannon AI Pentester (Keygraph)',
          source: 'external_agent',
          repository: 'https://github.com/KeygraphHQ/shannon',
          license: 'AGPL-3.0',
          integration: 'Harici CLI sarmalayıcı (Node.js 22+ / Docker)',
          node: {
            available: !node_path.nil?, path: node_path, version: node_ver,
            major: node_major, minimum: MIN_NODE_MAJOR, ok: node_ok
          },
          npx: { available: npx_ok, path: npx_path },
          docker: {
            available: !docker_path.nil?, path: docker_path,
            version: docker_ver, daemon_version: docker_server, ok: docker_ok
          },
          ai_credentials: {
            visible: credentials_ready,
            env_vars: creds,
            accepted_env_vars: PROVIDER_ENV_KEYS,
            note: 'Anahtarlar yalnızca sunucu ortamından okunur; API/UI üzerinden alınmaz veya döndürülmez.'
          },
          platform_ready: platform_ready,
          credentials_ready: credentials_ready,
          runnable: platform_ready && credentials_ready,
          missing: missing,
          requires_consent: true,
          requires_authorized: true,
          scope_action: 'exploit',
          simulated: false,
          notes: [
            'Shannon ayrı bir Node.js/Docker süreci olarak çalışır; kaynak kodunu içermez.',
            'Çalıştırmak için hedef URL kapsamda "exploit" eylemiyle yetkili olmalı ve onay kutuları işaretlenmelidir.',
            'Yalnızca kendi uygulamanız / yazılı yetkiniz olan staging veya yerel ortamda kullanın.'
          ]
        }
        @cache = result
        @cache_at = Time.now
        result
      end

      def reset_status_cache!
        @cache = nil
        @cache_at = nil
      end

      # ── İstek doğrulama (yan etkisiz; birim testlerinde kullanılır) ──
      def validate_request(body)
        body = body.is_a?(Hash) ? body : {}
        return { ok: false, error: 'consent_required', detail: 'authorized=true ve consent=true zorunludur' } unless truthy?(body['authorized']) && truthy?(body['consent'])

        url = body['url'].to_s.strip
        return { ok: false, error: 'url_required' } if url.empty?
        uri = begin
          URI.parse(url)
        rescue
          nil
        end
        unless uri && %w[http https].include?(uri.scheme.to_s) && !uri.host.to_s.empty?
          return { ok: false, error: 'invalid_url', detail: 'http:// veya https:// URL gerekli' }
        end
        target = uri.host.to_s.sub(/\A\[/, '').sub(/\]\z/, '')

        repo_raw = body['repo'].to_s.strip
        return { ok: false, error: 'repo_required' } if repo_raw.empty?
        repo = File.expand_path(repo_raw)
        return { ok: false, error: 'repo_not_found', detail: repo } unless File.directory?(repo)

        timeout = body['timeout'].to_i
        timeout = 7200 if timeout <= 0
        timeout = 14_400 if timeout > 14_400
        timeout = 60 if timeout < 60

        allowed, scope_info = NetworkAnalyzer::AuthzScope.authorized?(target, 'exploit')
        unless allowed
          return {
            ok: false, error: 'target_out_of_scope', target: target,
            detail: scope_info.is_a?(Hash) ? (scope_info[:reason] || scope_info['reason'] || 'scope_denied') : scope_info.to_s
          }
        end

        {
          ok: true, target: target, url: url, repo: repo,
          workspace_name: body['workspace'].to_s.strip,
          timeout: timeout
        }
      end

      def build_argv(npx_cmd, url:, repo:, outdir:, workspace:)
        Array(npx_cmd) + [
          '--yes', '@keygraph/shannon@latest', 'start',
          '-u', url.to_s, '-r', repo.to_s, '-o', outdir.to_s,
          '-w', workspace.to_s, '--follow'
        ]
      end

      # SARIF 2.1.0 dosyasını yerel bulgulara dönüştürür.
      def parse_sarif(path, target_host)
        return [] unless File.file?(path)
        return [] if File.size(path) > MAX_SARIF_BYTES
        raw = File.read(path, encoding: 'UTF-8')
        doc = JSON.parse(raw)
        return [] unless doc.is_a?(Hash)

        findings = []
        Array(doc['runs']).each do |run|
          next unless run.is_a?(Hash)
          tool_name = run.dig('tool', 'driver', 'name').to_s
          Array(run['results']).each do |item|
            next unless item.is_a?(Hash)
            props = item['properties'].is_a?(Hash) ? item['properties'] : {}
            msg = item.dig('message', 'text').to_s.gsub(/\s+/, ' ').strip
            rule_id = item['ruleId'].to_s.strip
            title = rule_id.empty? ? msg : "#{rule_id}: #{msg}"
            title = 'Shannon bulgusu' if title.strip.empty?
            loc = item.dig('locations', 0, 'physicalLocation', 'artifactLocation', 'uri').to_s
            line = item.dig('locations', 0, 'physicalLocation', 'region', 'startLine')
            sev = normalize_severity(props['severity'] || props['level'] || item['level'])
            status_text = props['status'].to_s.downcase
            verified = status_text == 'exploited' || props['verified'] == true
            cve_match = "#{msg} #{props.values.join(' ')}".scan(/CVE-\d{4}-\d{4,}/i).first
            port = props['port'] || props['port_number'] || uri_port(loc)
            findings << {
              title: title[0, 220],
              severity: sev,
              target: (props['target'] || props['host'] || target_host).to_s,
              port: port.to_i,
              service: props['service'].to_s.empty? ? nil : props['service'].to_s,
              cve: cve_match ? cve_match.upcase : nil,
              cvss_score: (props['cvss'] || props['cvss_score'] || nil),
              description: msg[0, 2000],
              remediation: props['remediation'].to_s[0, 2000],
              evidence: {
                sarif_rule_id: rule_id,
                level: item['level'],
                status: status_text,
                location: [loc, line].compact.join(':'),
                tool: tool_name,
                properties: props.slice('severity', 'status', 'verified', 'target', 'port')
              },
              verified: verified,
              source: 'shannon',
              category: 'shannon_finding',
              note: 'Shannon AI pentester SARIF çıktısından alındı; yalnızca araç tarafından raporlanan bulgu.'
            }
          end
        end
        findings
      rescue JSON::ParserError
        []
      rescue => _e
        []
      end

      # ── Görev başlatma ───────────────────────────────────────────────
      def start(body, state:, mutex:, broadcast: nil, audit: nil)
        validation = validate_request(body)
        return validation unless validation[:ok]

        runtime = status(force: true)
        unless runtime[:runnable]
          return {
            error: 'runtime_not_ready', target: validation[:target],
            detail: runtime[:missing],
            runtime: {
              node: runtime[:node], npx: runtime[:npx], docker: runtime[:docker],
              ai_credentials: runtime[:ai_credentials]
            },
            simulated: false
          }
        end

        task_id = SecureRandom.hex(8)
        outdir = File.expand_path("../../data/shannon/#{task_id}", __dir__)
        FileUtils.mkdir_p(outdir)
        workspace = validation[:workspace_name].to_s.empty? ? "netanalyzer-#{task_id}" : validation[:workspace_name].gsub(/[^A-Za-z0-9_.-]/, '-')[0, 60]
        workspace = "netanalyzer-#{task_id}" if workspace.empty?

        npx_cmd = npx_command
        argv = build_argv(npx_cmd, url: validation[:url], repo: validation[:repo],
                          outdir: outdir, workspace: workspace)
        display = argv.map { |a| a.to_s =~ /\s/ ? "\"#{a}\"" : a }.join(' ')

        task = {
          task_id: task_id, tool: 'shannon', target: validation[:target],
          url: validation[:url], repo: validation[:repo], workspace: workspace,
          output_dir: outdir, status: 'running', started_at: Time.now.iso8601,
          finished_at: nil, exit_code: nil, command: display,
          output: '', findings: [], artifacts: [], counts: {},
          timeout: validation[:timeout], cancel: false,
          source: 'shannon_external_agent', simulated: false,
          note: 'Shannon harici CLI süreci başlatıldı; çıktı ve bulgular gerçek süreçten gelir.'
        }
        mutex.synchronize do
          state[:shannon_tasks] ||= {}
          state[:shannon_tasks][task_id] = task
        end

        audit&.call(
          action: 'shannon_scan', target: validation[:target], task_id: task_id,
          result: { template: 'shannon_external_agent', repo: validation[:repo], source: 'local_wrapper' }
        )

        Thread.new do
          run_task(task_id, argv, state: state, mutex: mutex, broadcast: broadcast, audit: audit)
        end

        {
          task_id: task_id, status: 'started', target: validation[:target],
          url: validation[:url], repo: validation[:repo],
          output_dir: outdir, workspace: workspace, simulated: false
        }
      end

      def cancel(task_id, state:, mutex:, broadcast: nil)
        ok = false
        mutex.synchronize do
          task = (state[:shannon_tasks] || {})[task_id.to_s]
          if task && %w[running queued].include?(task[:status].to_s)
            task[:cancel] = true
            ok = true
          end
        end
        broadcast&.call('shannon_cancelled', { task_id: task_id, status: 'cancelling' }) if ok
        { task_id: task_id.to_s, status: ok ? 'cancelling' : 'not_running' }
      end

      private

      def run_task(task_id, argv, state:, mutex:, broadcast:, audit:)
        task = mutex.synchronize { state[:shannon_tasks][task_id] }
        timeout = task[:timeout].to_i
        started = Time.now
        exit_code = nil
        timed_out = false
        cancelled = false
        stderr_tail = ''
        spawn_opts = {}
        spawn_opts[:pgroup] = true unless WINDOWS

        begin
          Open3.popen3(*argv, **spawn_opts) do |stdin, stdout, stderr, wait_thr|
            stdin.close rescue nil
            pid = wait_thr.pid
            mutex.synchronize do
              task[:pid] = pid
              state[:shannon_tasks][task_id] = task
            end

            readers = [
              Thread.new do
                begin
                  stdout.each_line do |line|
                    append_line(task_id, line, state: state, mutex: mutex, broadcast: broadcast)
                  end
                rescue
                  nil
                ensure
                  stdout.close rescue nil
                end
              end,
              Thread.new do
                begin
                  stderr.each_line do |line|
                    text = clean_line(line)
                    stderr_tail = (stderr_tail + text + "\n")[-4000..] || stderr_tail
                    append_line(task_id, line, state: state, mutex: mutex, broadcast: broadcast)
                  end
                rescue
                  nil
                ensure
                  stderr.close rescue nil
                end
              end
            ]

            loop do
              if wait_thr.join(0.5)
                exit_code = wait_thr.value.exitstatus
                break
              end
              flag_cancel = mutex.synchronize { state[:shannon_tasks][task_id][:cancel] == true }
              if flag_cancel
                cancelled = true
                kill_tree(pid)
                begin
                  exit_code = wait_thr.value.exitstatus
                rescue
                  exit_code = nil
                end
                break
              end
              if (Time.now - started) > timeout
                timed_out = true
                kill_tree(pid)
                begin
                  exit_code = wait_thr.value.exitstatus
                rescue
                  exit_code = nil
                end
                break
              end
            end

            readers.each { |t| t.join(2) }
          end

          artifacts = collect_artifacts(task[:output_dir])
          sarif_files = artifacts.select { |a| a[:type] == 'sarif' }
          findings = sarif_files.flat_map { |a| parse_sarif(a[:path], task[:target]) }
          if cancelled || timed_out || exit_code.to_i != 0
            findings = []
          end

          final_status = if cancelled
                           'cancelled'
                         elsif timed_out
                           'error'
                         elsif exit_code.to_i.zero?
                           'completed'
                         else
                           'failed'
                         end

          counts = %w[critical high medium low info].each_with_object({}) do |sev, h|
            h[sev] = findings.count { |f| f[:severity] == sev }
          end

          final = {
            status: final_status,
            exit_code: exit_code,
            finished_at: Time.now.iso8601,
            duration_s: (Time.now - started).round(2),
            artifacts: artifacts,
            findings: findings,
            counts: counts.merge('findings' => findings.length),
            stderr_excerpt: stderr_tail[0, 2000],
            error: (timed_out ? 'timeout' : (cancelled ? 'cancelled' : (exit_code.to_i.zero? ? nil : "exit_code_#{exit_code}"))),
            note: if final_status == 'completed'
                    'Shannon süreci tamamlandı; bulgular yalnızca SARIF/rapor çıktısından alındı.'
                  elsif timed_out
                    'Shannon süreci zaman aşımına uğradı ve sonlandırıldı; bulgular kaydedilmedi.'
                  elsif cancelled
                    'Shannon süreci iptal edildi; bulgular kaydedilmedi.'
                  else
                    'Shannon süreci sıfır dışı kodla çıktı; bulgular kaydedilmedi.'
                  end
          }

          mutex.synchronize do
            tracked = state[:shannon_tasks][task_id]
            tracked.merge!(final)
            state[:shannon_tasks][task_id] = tracked
            if tracked[:status] == 'completed'
              entry = {
                task_id: task_id, tool: 'shannon', target: tracked[:target],
                status: 'completed', available: true, command: tracked[:command],
                started_at: tracked[:started_at], finished_at: tracked[:finished_at],
                summary: {
                  findings: findings.length, artifacts: artifacts.length,
                  exit_code: exit_code
                },
                findings: findings, artifacts: artifacts,
                report_paths: artifacts.map { |a| a[:path] },
                raw_excerpt: tracked[:output].to_s[-4000..].to_s,
                stderr_excerpt: stderr_tail[0, 1000],
                verification: 'shannon_external_sarif'
              }
              state[:tool_results] ||= {}
              state[:tool_results][task_id] = entry
            end
          end

          broadcast&.call('shannon_complete', { task_id: task_id, status: final_status, counts: final[:counts] })
        rescue => e
          mutex.synchronize do
            tracked = (state[:shannon_tasks] || {})[task_id] || {}
            tracked[:status] = 'error'
            tracked[:error] = e.message.to_s[0, 240]
            tracked[:finished_at] = Time.now.iso8601
            state[:shannon_tasks][task_id] = tracked
          end
          broadcast&.call('shannon_error', { task_id: task_id, error: e.message.to_s[0, 240] })
        ensure
          if audit
            begin
              audit.call(action: 'shannon_scan_finished', target: task[:target].to_s, task_id: task_id,
                         result: { status: task[:status].to_s, exit_code: exit_code })
            rescue
              nil
            end
          end
        end
      end

      def append_line(task_id, line, state:, mutex:, broadcast:)
        text = clean_line(line)
        mutex.synchronize do
          task = (state[:shannon_tasks] || {})[task_id]
          next unless task
          out = task[:output].to_s + text + "\n"
          out = out[-MAX_OUTPUT_CHARS..] || out if out.length > MAX_OUTPUT_CHARS
          task[:output] = out
          task[:output_lines] = task[:output_lines].to_i + 1
        end
        broadcast&.call('shannon_output', { task_id: task_id, line: text })
      end

      def clean_line(line)
        text = line.to_s.encode('UTF-8', invalid: :replace, undef: :replace, replace: '?')
        text.gsub(/\r/, '').rstrip
      rescue
        ''
      end

      def collect_artifacts(dir)
        return [] unless dir && Dir.exist?(dir)
        files = Dir.glob(File.join(dir, '**', '*'), File::FNM_DOTMATCH).select do |p|
          File.file?(p) && !p.include?("#{File::SEPARATOR}.shannon#{File::SEPARATOR}")
        end
        files.sort.first(MAX_ARTIFACTS).map do |p|
          ext = File.extname(p).downcase
          type = case ext
                 when '.sarif' then 'sarif'
                 when '.pdf' then 'pdf'
                 when '.md' then 'markdown'
                 when '.json' then 'json'
                 when '.html' then 'html'
                 else 'file'
                 end
          { name: File.basename(p), path: p, type: type, size: (File.size(p) rescue 0) }
        end
      rescue
        []
      end

      def npx_command
        npx = executable('npx')
        if WINDOWS
          node = executable('node')
          if node
            cli = File.join(File.dirname(node), 'node_modules', 'npm', 'bin', 'npx-cli.js')
            return [node, cli] if File.file?(cli)
          end
        end
        [npx]
      end

      def executable(name)
        NetworkAnalyzer::ExecutableFinder.verified_path(name)
      rescue
        nil
      end

      def probe_version(path, arg)
        out, _err, st = Timeout.timeout(5) { Open3.capture3(path.to_s, arg.to_s) }
        line = out.to_s.lines.first.to_s.strip
        st.success? || !line.empty? ? line[0, 160] : nil
      rescue
        nil
      end

      def probe_docker_server(path)
        out, _err, st = Timeout.timeout(4) { Open3.capture3(path.to_s, 'version', '--format', '{{.Server.Version}}') }
        line = out.to_s.strip.lines.first.to_s.strip
        st.success? && !line.empty? ? line : nil
      rescue
        nil
      end

      def visible_credential_env
        PROVIDER_ENV_KEYS.select { |k| !ENV[k].to_s.strip.empty? }
      end

      def truthy?(value)
        v = value.is_a?(String) ? value.strip.downcase : value
        [true, 1, '1', 'true', 'yes', 'on', 'evet'].include?(v)
      end

      def normalize_severity(value)
        sev = value.to_s.strip.downcase
        return sev if %w[critical high medium low info].include?(sev)
        case sev
        when 'error', 'crit' then 'high'
        when 'warning', 'moderate' then 'medium'
        when 'note' then 'low'
        else 'info'
        end
      end

      def uri_port(text)
        begin
          uri = URI.parse(text.to_s)
          return uri.port if uri.port && uri.port.between?(1, 65_535)
        rescue
          nil
        end
        text.to_s[/:(\d{1,5})(?:\/|$)/, 1]&.to_i
      rescue
        nil
      end

      def kill_tree(pid)
        if WINDOWS
          system('taskkill', '/PID', pid.to_s, '/T', '/F', out: File::NULL, err: File::NULL)
        else
          begin
            Process.kill('TERM', -pid)
          rescue
            begin
              Process.kill('TERM', pid)
            rescue
              nil
            end
          end
          sleep 0.5
          begin
            Process.kill('KILL', -pid)
          rescue
            begin
              Process.kill('KILL', pid)
            rescue
              nil
            end
          end
        end
      rescue
        nil
      end
    end
  end
end
