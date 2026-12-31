# encoding: UTF-8
# lib/network_analyzer/load_harness.rb
# Kontrollü, sınırlı ve izole yük testi (ramp) motoru.
#
# Sınırlar:
# - Yalnızca consent=true + authorized=true + AuthzScope('loadtest') + hedef allowlist'te ise çalışır.
# - Cloud metadata, link-local, IPv4-mapped, multicast/unspecified hedefler her zaman reddedilir.
# - Eşzamanlılık, RPS, aşama sayısı ve süre sert üst sınırlarla kırpılır (sınırsız DDoS değildir).
# - Yalnızca gerçek HTTP GET istekleri ölçülür; sahte metrik üretilmez.
# - Yanıt gövdesinden WAF/CAPTCHA/challenge tespiti yapılır ve aşama işaretlenir; tespit
#   edilirse aşama ve kalan aşamalar güvenli biçimde durdurulur.
# - Acil durdurma her an önceliklidir (cooperative cancel + kısa timeout).
# - Opsiyonel Prometheus node_exporter / Grafana API CPU-bellek örnekleri aynı zaman çizelgesine eklenir.
require 'json'
require 'time'
require 'uri'
require 'ipaddr'
require 'resolv'
require 'net/http'
require 'openssl'
require 'socket'
require 'securerandom'

module NetworkAnalyzer
  module LoadHarness
    ALLOWLIST_FILE = ENV['NETANALYZER_LOADTEST_ALLOWLIST'] ||
                     File.expand_path('../../config/load_test_allowlist.json', __dir__)
    METRICS_ALLOWLIST_FILE = ENV['NETANALYZER_METRICS_ALLOWLIST'] ||
                             File.expand_path('../../config/metrics_allowlist.json', __dir__)
    TRUTHY = [true, 1, '1', 'true', 'yes', 'on', 'evet'].freeze

    DEFAULT_STAGES = [10, 25, 50].freeze
    MAX_CONCURRENCY = 200
    MAX_RPS = 500
    MAX_STAGES = 5
    MAX_STAGE_DURATION_SEC = 60
    MAX_TOTAL_DURATION_SEC = 180
    REQUEST_TIMEOUT_SEC = 4.0
    MAX_BODY_BYTES = 32 * 1024
    MAX_URL_LENGTH = 2048

    BLOCKED_HOSTS = %w[
      metadata.google.internal metadata.azure.internal metadata.tencentyun.com
      metadata.oraclecloud.com metadata.azure.com metadata
    ].freeze

    WAF_PATTERNS = [
      /attention required!\s*\|\s*cloudflare/,
      /sorry, you have been blocked/,
      /access denied/,
      /request blocked/,
      /web application firewall/,
      /incapsula incident/,
      /sucuri website firewall/,
      /akamai reference/,
      /bot manager/,
      /rate limit exceeded/,
      /too many requests/,
      /ddos protection/,
      /\bwaf\b/i
    ].freeze
    CHALLENGE_PATTERNS = [
      /captcha/,
      /recaptcha/,
      /hcaptcha/,
      /turnstile/,
      /cf-chl/,
      /challenge-platform/,
      /verify you are human/,
      /are you a robot/,
      /checking your browser/,
      /just a moment\.\.\./,
      /ddos-guard/
    ].freeze

    SAFETY_NOTE = 'Bu motor kontrollü, allowlist sınırlı bir yük testi aracıdır; sınırsız DDoS değildir. ' \
                  'Aşama eşzamanlılığı, saniyelik istek hızı, aşama sayısı ve toplam süre sert sınırlarla kırpılır. ' \
                  'WAF/CAPTCHA/challenge algılanırsa aşama işaretlenir ve test güvenli biçimde durdurulur.'

    @runners = {}
    @runners_mutex = Mutex.new

    class << self
      def caps
        {
          max_concurrency: MAX_CONCURRENCY,
          max_rps: MAX_RPS,
          max_stages: MAX_STAGES,
          max_stage_duration_sec: MAX_STAGE_DURATION_SEC,
          max_total_duration_sec: MAX_TOTAL_DURATION_SEC,
          request_timeout_sec: REQUEST_TIMEOUT_SEC,
          max_url_length: MAX_URL_LENGTH
        }
      end

      def reset!
        @runners_mutex.synchronize { @runners = {} }
      end

      def status
        allow = load_allowlist
        metrics_allow = load_metrics_allowlist
        active = @runners_mutex.synchronize do
          @runners.values.find { |r| r.running? || r.status == 'queued' }
        end
        active_snap = active ? active.snapshot : nil
        {
          available: allow[:loaded],
          allowlist_path: allow[:path],
          allowlist_loaded: allow[:loaded],
          allowlist_error: allow[:reason],
          allowed_hosts: Array(allow[:allowed_hosts]),
          active_run: active_snap ? active_snap.slice(:run_id, :status, :target_url, :started_at) : nil,
          caps: caps,
          default_stages: DEFAULT_STAGES,
          default_stage_duration_sec: 10,
          metrics_allowlist_loaded: metrics_allow[:loaded],
          metrics_allowed_hosts: Array(metrics_allow[:allowed_hosts]),
          metrics_note: 'Prometheus node_exporter/Grafana entegrasyonu opsiyoneldir; metric allowlist dışı adres reddedilir; yanıt yoksa değer uydurulmaz.',
          requires_consent: true,
          requires_authorized: true,
          requires_scope: true,
          simulated: false,
          safety_note: SAFETY_NOTE,
          waf_detection: 'HTTP yanıt gövdesi + durum kodu imzaları'
        }
      end

      def load_allowlist(path: ALLOWLIST_FILE)
        return { loaded: false, reason: 'allowlist_file_missing', path: path } unless File.file?(path)
        data = JSON.parse(File.read(path, encoding: 'UTF-8'))
        return { loaded: false, reason: 'invalid_allowlist_format', path: path } unless data.is_a?(Hash)
        hosts = Array(data['allowed_hosts']).map { |h| h.to_s.strip.downcase }.reject(&:empty?).uniq
        return { loaded: false, reason: 'no_allowed_hosts', path: path } if hosts.empty?
        {
          loaded: true,
          path: path,
          allowed_hosts: hosts,
          max_concurrency: [[data['max_concurrency'].to_i, 1].max, MAX_CONCURRENCY].min,
          max_rps: [[data['max_rps'].to_i, 1].max, MAX_RPS].min,
          max_stages: [[data['max_stages'].to_i, 1].max, MAX_STAGES].min,
          max_stage_duration_sec: [[data['max_stage_duration_sec'].to_i, 1].max, MAX_STAGE_DURATION_SEC].min,
          max_total_duration_sec: [[data['max_total_duration_sec'].to_i, 1].max, MAX_TOTAL_DURATION_SEC].min
        }
      rescue JSON::ParserError => e
        { loaded: false, reason: "invalid_json: #{e.message[0, 120]}", path: path }
      rescue => e
        { loaded: false, reason: "load_error: #{e.message[0, 120]}", path: path }
      end

      def load_metrics_allowlist(path: METRICS_ALLOWLIST_FILE)
        return { loaded: false, reason: 'metrics_allowlist_missing', path: path, allowed_hosts: [] } unless File.file?(path)
        data = JSON.parse(File.read(path, encoding: 'UTF-8'))
        hosts = data.is_a?(Hash) ? Array(data['allowed_hosts']) : []
        hosts = hosts.map { |h| h.to_s.strip.downcase }.reject(&:empty?).uniq
        return { loaded: false, reason: 'no_metrics_allowed_hosts', path: path, allowed_hosts: [] } if hosts.empty?
        { loaded: true, path: path, allowed_hosts: hosts }
      rescue
        { loaded: false, reason: 'metrics_allowlist_invalid', path: path, allowed_hosts: [] }
      end

      def truthy?(value)
        v = value.is_a?(String) ? value.strip.downcase : value
        TRUTHY.include?(v)
      end

      def blocked_host?(host)
        h = host.to_s.strip.downcase.delete('[]')
        return true if h.empty? || BLOCKED_HOSTS.include?(h)
        begin
          ip = IPAddr.new(h)
          return true if ip.ipv4_mapped?
          return true if ip.link_local?
          return true if ip.ipv6? && ip.to_string.downcase.start_with?('fe80')
          return true if ip.ipv4? && (ip.to_i == 0 || ip.to_s == '169.254.169.254')
          return true if ip.ipv4? && ip.to_s.split('.').first.to_i >= 224
        rescue IPAddr::InvalidAddressError
          # hostname; metadata isimleri yukarıda engellendi
        end
        false
      end

      def resolve_blocked?(host)
        names = Resolv.getaddresses(host.to_s)
        return false if names.empty?
        names.any? do |addr|
          ip = IPAddr.new(addr)
          (ip.ipv4_mapped?) || ip.link_local? ||
            (ip.ipv4? && ip.to_s == '169.254.169.254') ||
            (ip.ipv4? && (ip.to_i == 0 || ip.to_s.split('.').first.to_i >= 224)) ||
            (ip.ipv6? && ip.to_string.downcase.start_with?('fe80'))
        end
      rescue
        false
      end

      def host_allowed?(host, allowed_hosts)
        h = host.to_s.strip.downcase
        Array(allowed_hosts).any? do |allowed|
          a = allowed.to_s.strip.downcase
          next false if a.empty?
          if a.start_with?('.')
            h.end_with?(a) && h.length > a.length
          else
            h == a
          end
        end
      end

      def validate_target_url(raw_url, allow)
        text = raw_url.to_s.strip
        return [nil, 'invalid_target_url'] if text.empty? || text.length > MAX_URL_LENGTH
        uri = begin
          URI.parse(text)
        rescue URI::InvalidURIError
          nil
        end
        return [nil, 'invalid_target_url'] unless uri
        return [nil, 'invalid_scheme'] unless %w[http https].include?(uri.scheme.to_s.downcase)
        return [nil, 'invalid_target_url'] if uri.host.to_s.empty?
        return [nil, 'credentials_in_url_not_allowed'] if uri.userinfo
        return [nil, 'invalid_port'] unless uri.port.to_i.between?(1, 65_535)
        host = uri.host.to_s.downcase
        return [nil, 'target_blocked'] if blocked_host?(host)
        return [nil, 'target_blocked'] if resolve_blocked?(host)
        return [nil, 'target_not_allowlisted'] unless host_allowed?(host, allow[:allowed_hosts])
        [uri, nil]
      end

      def normalize_stages(raw, duration_raw, allow)
        warnings = []
        raw_list = case raw
                   when Array then raw
                   when String
                     raw.split(/[,\s;]+/).reject(&:empty?)
                   else
                     raw.nil? ? DEFAULT_STAGES : [raw]
                   end
        numbers = raw_list.map { |x| x.to_s.to_i }.select(&:positive?)
        numbers = DEFAULT_STAGES.dup if numbers.empty?
        if numbers.length > allow[:max_stages].to_i
          warnings << "Aşama sayısı #{allow[:max_stages]} ile sınırlandı."
          numbers = numbers.first(allow[:max_stages].to_i)
        end
        if numbers.any? { |n| n > allow[:max_concurrency].to_i }
          numbers = numbers.map { |n| [n, allow[:max_concurrency].to_i].min }
          warnings << "Eşzamanlılık üst sınırı #{allow[:max_concurrency]} olarak uygulandı."
        end

        durations = case duration_raw
                    when Array then duration_raw
                    when String
                      duration_raw.split(/[,\s;]+/).reject(&:empty?).map(&:to_i)
                    when nil then []
                    else [duration_raw.to_i]
                    end
        durations = [10] if durations.empty?
        stages = numbers.each_with_index.map do |n, idx|
          d = durations[idx] || durations.last || 10
          d = d.to_i
          d = 10 if d <= 0
          clamped = [[d, 1].max, allow[:max_stage_duration_sec].to_i].min
          warnings << "Aşama #{idx + 1} süresi #{allow[:max_stage_duration_sec]} sn ile sınırlandı." if clamped != d
          { concurrency: n.to_i, duration_sec: clamped }
        end
        total_cap = allow[:max_total_duration_sec].to_i
        if stages.sum { |s| s[:duration_sec] } > total_cap
          warnings << "Toplam süre #{total_cap} sn ile sınırlandı."
          while stages.sum { |s| s[:duration_sec] } > total_cap && stages.length > 1
            excess = stages.sum { |s| s[:duration_sec] } - total_cap
            last = stages.last
            if last[:duration_sec] - excess >= 1
              last[:duration_sec] -= excess
            else
              reduce = last[:duration_sec] - 1
              last[:duration_sec] = 1
              excess -= reduce
              stages.pop if excess.positive?
            end
          end
          if stages.length == 1 && stages[0][:duration_sec] > total_cap
            stages[0][:duration_sec] = total_cap
          end
          stages = [{ concurrency: numbers.first, duration_sec: total_cap }] if stages.empty?
        end
        [stages, warnings.uniq]
      end

      def preflight(url:, stages: nil, stage_duration_sec: 30, consent: false, authorized: false,
                    scope_check: nil, audit: nil, allowlist: nil, audit_action: 'load_harness')
        attempt = lambda do |result|
          audit_attempt(audit, action: audit_action,
                        target: (result[:target] || result[:host] || result[:target_url]).to_s,
                        task_id: result[:task_id], result: result.slice(:status, :reason, :warnings, :stages))
        end
        target_label = begin
          uri = URI.parse(url.to_s)
          uri.host.to_s
        rescue
          'invalid'
        end
        unless truthy?(consent) && truthy?(authorized)
          res = denied_result('consent_required', 'consent=true ve authorized=true zorunludur', target_label)
          attempt.call(res)
          return res
        end
        allow = allowlist || load_allowlist
        unless allow.is_a?(Hash) && allow[:loaded]
          res = denied_result('allowlist_unavailable', 'Yük testi hedef allowlist dosyası yüklenemedi; fail-closed.', target_label)
          attempt.call(res)
          return res
        end
        allowlist_required_keys = %i[allowed_hosts max_concurrency max_rps max_stages max_stage_duration_sec max_total_duration_sec]
        unless allowlist_required_keys.all? { |k| allow.key?(k) }
          res = denied_result('invalid_allowlist', 'Allowlist biçimi geçersiz.', target_label)
          attempt.call(res)
          return res
        end
        uri, err = validate_target_url(url, allow)
        unless uri
          res = denied_result(err, 'Hedef URL güvenli allowlist/kapsam kurallarını geçmedi.', target_label)
          attempt.call(res)
          return res
        end
        host = uri.host.to_s.downcase
        unless scope_check.respond_to?(:call)
          res = denied_result('scope_check_unavailable', 'AuthzScope kapsam kapısı yok; fail-closed.', host)
          attempt.call(res)
          return res
        end
        scoped = begin
          scope_check.call(host, 'loadtest')
        rescue StandardError
          false
        end
        unless scoped
          res = denied_result('target_out_of_scope', 'Hedef yetkili kapsamda değil; fail-closed.', host)
          attempt.call(res)
          return res
        end

        normalized_stages, warnings = normalize_stages(stages, stage_duration_sec, allow)
        rps = [[allow[:max_rps].to_i, 1].max, MAX_RPS].min
        result = {
          status: 'ok',
          target: host,
          target_url: uri.to_s,
          host: host,
          port: uri.port.to_i,
          scheme: uri.scheme.to_s.downcase,
          path: uri.request_uri.to_s,
          stages: normalized_stages,
          max_rps: rps,
          request_timeout_sec: REQUEST_TIMEOUT_SEC,
          warnings: warnings,
          caps: caps,
          simulated: false,
          source: 'controlled_load_harness',
          safety_note: SAFETY_NOTE,
          note: 'Yalnızca yetkili, allowlist sınırlı hedefe gerçek HTTP GET istekleri gönderilir.'
        }
        attempt.call(result)
        result
      end

      def register_runner(runner)
        @runners_mutex.synchronize do
          @runners[runner.id] = runner
          if @runners.length > 60
            finished = @runners.values.select { |r| r.finished? }.sort_by(&:started_at_epoch)
            finished.first(@runners.length - 60).each { |r| @runners.delete(r.id) } if finished.length > 4
          end
        end
        runner
      end

      def runner(id)
        @runners_mutex.synchronize { @runners[id.to_s] }
      end

      def runner_snapshot(id)
        r = runner(id)
        r ? r.snapshot : nil
      end

      def stop_run(id)
        r = runner(id)
        return { status: 'not_found', run_id: id.to_s, simulated: false } unless r
        r.cancel!('operator_emergency_stop')
        { status: 'stop_requested', run_id: id.to_s, snapshot: r.snapshot, simulated: false }
      end

      # Tüm çalışan/kuyruktaki runner'ları iptal eder, sınırlı süre gerçek
      # ipliklerin durmasını bekler ve gerekirse kalanları force-kill eder.
      def emergency_stop(wait_sec = 1.0)
        started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        list = @runners_mutex.synchronize do
          @runners.values.select { |r| r.running? || r.status == 'queued' }
        end
        handles = {}
        list.each { |r| handles[r.id] = r.emergency_stop_handles }
        list.each { |r| r.cancel!('emergency_stop') }
        list.each do |r|
          h = handles[r.id] || {}
          next unless h[:run_thread].nil? && h[:workers].empty? && h[:metrics_thread].nil?
          r.force_finish_cancelled!('emergency_stop') unless r.finished?
        end

        deadline = started + wait_sec.to_f
        loop do
          done = list.all? do |r|
            snap = r.liveness_after_stop
            snap[:finished] && !snap[:run_alive] &&
              snap[:workers_alive].zero? && !snap[:metrics_alive]
          end
          break if done
          remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
          break if remaining <= 0
          sleep [remaining, 0.02].min
        end

        list.each do |r|
          snap = r.liveness_after_stop
          need_force = !snap[:finished] || snap[:run_alive] ||
                       snap[:workers_alive].positive? || snap[:metrics_alive]
          r.force_terminate_threads!(0.2) if need_force
        end
        list.each do |r|
          r.force_finish_cancelled!('emergency_stop') unless r.finished?
        end

        total_threads = 0
        details = list.map do |r|
          h = handles[r.id] || {}
          after = r.liveness_after_stop
          captured_workers = Array(h[:workers]).select { |t| t.respond_to?(:alive?) }
          worker_stopped = captured_workers.count { |t| !t.alive? }
          runner_stopped = h[:run_thread] && !h[:run_thread].alive? ? 1 : 0
          metrics_stopped = h[:metrics_thread] && !h[:metrics_thread].alive? ? 1 : 0
          stopped_threads = worker_stopped + runner_stopped + metrics_stopped
          total_threads += stopped_threads
          {
            run_id: r.id, status: after[:status],
            stopped_threads: stopped_threads,
            worker_threads: worker_stopped,
            runner_thread: runner_stopped,
            metrics_thread: metrics_stopped,
            still_alive: after[:run_alive] || after[:workers_alive].positive? || after[:metrics_alive] ||
                         captured_workers.any?(&:alive?)
          }
        end
        remaining = details.count { |d| d[:still_alive] }
        {
          status: remaining.zero? ? 'stopped' : 'stop_timeout',
          stopped: list.map(&:id),
          count: total_threads,
          remaining: remaining,
          elapsed_sec: (Process.clock_gettime(Process::CLOCK_MONOTONIC) - started).round(3),
          runners: details,
          simulated: false
        }
      end

      def runners_snapshot
        list = @runners_mutex.synchronize { @runners.values }
        list.sort_by { |r| r.started_at_epoch }.reverse.first(30).map(&:snapshot)
      end

      def audit_attempt(audit, payload)
        return unless audit.respond_to?(:call)
        audit.call(payload)
      rescue StandardError
        nil
      end

      def denied_result(reason, detail, target = '')
        {
          status: 'denied', reason: reason, error: reason, detail: detail,
          target: target, simulated: false, safety_note: SAFETY_NOTE
        }
      end

      def error_result(reason, detail, target = '')
        {
          status: 'error', reason: reason, error: reason, detail: detail,
          target: target, simulated: false, safety_note: SAFETY_NOTE
        }
      end

      # Runner örneğini oluşturur. Testlerde metrics_fetcher/http_factory enjekte edilebilir.
      def build_runner(preflight:, run_id: nil, metrics: nil, metrics_fetcher: nil)
        Runner.new(preflight: preflight, run_id: run_id, metrics: metrics, metrics_fetcher: metrics_fetcher)
      end

      def fetch_metrics(metrics_cfg)
        cfg = metrics_cfg.is_a?(Hash) ? metrics_cfg : {}
        base = (cfg['url'] || cfg[:url] || cfg['prometheus_url'] || cfg[:prometheus_url] ||
                cfg['grafana_url'] || cfg[:grafana_url]).to_s.strip
        grafana = !(cfg['grafana_url'] || cfg[:grafana_url]).to_s.strip.empty?
        datasource = (cfg['datasource_id'] || cfg[:datasource_id] || '1').to_s.gsub(/[^A-Za-z0-9_-]/, '')
        cpu_query = (cfg['cpu_query'] || cfg[:cpu_query] ||
                     '100 - (avg(rate(node_cpu_seconds_total{mode="idle"}[1m])) * 100)').to_s
        mem_query = (cfg['memory_query'] || cfg[:memory_query] ||
                     '100 * (1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)').to_s
        allow = load_metrics_allowlist
        unless allow[:loaded]
          return { at: Time.now.utc.iso8601, cpu_percent: nil, memory_percent: nil, error: 'metrics_allowlist_unavailable' }
        end
        uri = begin
          URI.parse(base)
        rescue URI::InvalidURIError
          nil
        end
        unless uri && %w[http https].include?(uri.scheme.to_s.downcase) && !uri.host.to_s.empty? &&
               !uri.userinfo && !blocked_host?(uri.host) && !resolve_blocked?(uri.host) &&
               host_allowed?(uri.host, allow[:allowed_hosts])
          return { at: Time.now.utc.iso8601, cpu_percent: nil, memory_percent: nil, error: 'metrics_url_not_allowed' }
        end
        query_base = if grafana
                       "#{uri.to_s.sub(%r{/+\z}, '')}/api/datasources/proxy/#{datasource}/api/v1/query"
                     else
                       "#{uri.to_s.sub(%r{/+\z}, '')}/api/v1/query"
                     end
        token = ENV[grafana ? 'NETANALYZER_GRAFANA_TOKEN' : 'NETANALYZER_PROMETHEUS_TOKEN'].to_s
        query_value = lambda do |expr|
          q = URI.encode_www_form(query: expr.to_s[0, 400])
          q_uri = URI.parse("#{query_base}?#{q}")
          http = Net::HTTP.new(q_uri.host, q_uri.port)
          http.use_ssl = q_uri.scheme == 'https'
          if http.use_ssl?
            http.verify_mode = OpenSSL::SSL::VERIFY_PEER
          end
          http.open_timeout = 2
          http.read_timeout = 2
          req = Net::HTTP::Get.new(q_uri.request_uri)
          req['Authorization'] = "Bearer #{token}" unless token.empty?
          res = http.start { |h| h.request(req) }
          return [nil, "metrics_http_#{res.code}"] unless res.code.to_i == 200
          body = begin
            JSON.parse(res.body.to_s)
          rescue
            return [nil, 'metrics_invalid_json']
          end
          return [nil, 'metrics_api_error'] unless body['status'].to_s == 'success'
          data = body.dig('data', 'result')
          first = data.is_a?(Array) ? data.first : nil
          if first.is_a?(Hash) && first['value'].is_a?(Array)
            return [first['value'][1].to_f, nil]
          elsif data.is_a?(Array) && data.length == 2 && !data[0].is_a?(Hash)
            return [data[1].to_f, nil]
          end
          [nil, 'metrics_no_data']
        rescue => e
          [nil, "#{e.class}: #{e.message.to_s[0, 120]}"]
        end
        cpu, cpu_err = query_value.call(cpu_query)
        mem, mem_err = query_value.call(mem_query)
        err_text = [cpu_err, mem_err].compact.uniq.join('; ')
        {
          at: Time.now.utc.iso8601,
          cpu_percent: cpu, memory_percent: mem,
          source: grafana ? 'grafana_api' : 'prometheus_api',
          error: err_text.empty? ? nil : err_text
        }
      end

      class RateLimiter
        def initialize(max_rps)
          @interval = 1.0 / [max_rps.to_f, 1.0].max
          @next_at = 0.0
          @mutex = Mutex.new
        end

        def acquire(cancel_proc)
          loop do
            return false if cancel_proc.call
            wait = nil
            @mutex.synchronize do
              now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
              if @next_at <= now
                @next_at = now + @interval
                return true
              end
              wait = @next_at - now
            end
            sleep([[wait.to_f, 0.001].max, 0.05].min)
          end
        end
      end

      # Windows'ta Net::HTTP'in varsayılan TCPSocket.open(open_timeout:) bağlantısı
      # Thread#kill ile kesilemez. Socket.tcp nonblocking bağlantı kullanır ve
      # acil durdurma sırasında işçi ipliği anında sonlanabilir.
      class InterruptibleHTTP < Net::HTTP
        private

        def timeouted_connect(conn_addr, conn_port)
          Socket.tcp(conn_addr, conn_port, @local_host, @local_port,
                     connect_timeout: @open_timeout)
        end
      end

      class Runner
        attr_reader :id, :status, :preflight

        def initialize(preflight:, run_id: nil, metrics: nil, metrics_fetcher: nil)
          @preflight = preflight
          @id = (run_id || SecureRandom.hex(6)).to_s
          @mutex = Mutex.new
          @status = 'queued'
          @cancel = false
          @stop_reason = nil
          @started_epoch = Time.now.to_f
          @started_mono = nil
          @started_at = nil
          @finished_at = nil
          @finished = false
          @stages = []
          @timeline = []
          @live_stage = nil
          @run_thread = nil
          @worker_threads = []
          @metrics_thread = nil
          @stopped_worker_threads = 0
          @metrics_samples = []
          @metrics_mutex = Mutex.new
          @protection_detected = false
          @protection_markers = []
          @metrics_cfg = normalize_metrics_cfg(metrics)
          @metrics_fetcher = metrics_fetcher.respond_to?(:call) ? metrics_fetcher : nil
          @rate_limiter = RateLimiter.new(preflight[:max_rps].to_i)
          @warnings = Array(preflight[:warnings]).dup
        end

        def started_at_epoch
          @started_epoch
        end

        def running?
          @status == 'running'
        end

        def finished?
          @finished
        end

        def cancel!(reason = 'cancelled_by_operator')
          @mutex.synchronize do
            @cancel = true
            @stop_reason ||= reason
          end
        end

        def run
          @mutex.synchronize do
            return @result if @finished
            @status = 'running'
            @started_mono = Process.clock_gettime(Process::CLOCK_MONOTONIC)
            @started_at = Time.now.utc.iso8601
            @run_thread = Thread.current
          end
          metrics_thread = start_metrics_poller if @metrics_cfg[:enabled] || @metrics_fetcher
          @mutex.synchronize { @metrics_thread = metrics_thread } if metrics_thread
          begin
            @preflight[:stages].each_with_index do |stage_cfg, idx|
              break if cancelled?
              stage = {
                index: idx,
                concurrency: stage_cfg[:concurrency].to_i,
                duration_sec: stage_cfg[:duration_sec].to_i,
                status: 'running',
                started_at: Time.now.utc.iso8601,
                started_mono: Process.clock_gettime(Process::CLOCK_MONOTONIC),
                ended_at: nil,
                total_requests: 0,
                responses: 0,
                connection_errors: 0,
                status_counts: Hash.new(0),
                latencies: [],
                buckets: {},
                waf_detected: false,
                challenge_detected: false,
                protection_markers: [],
                stopped_early: false,
                stop_reason: nil,
                skipped: false
              }
              @mutex.synchronize { @live_stage = stage }
              run_stage(stage)
              final = finalize_stage(stage)
              @mutex.synchronize do
                @stages << final
                @timeline.concat(final[:samples])
                @live_stage = nil
              end
              break if @protection_detected || cancelled?
            end
            # Kalan aşamaları atlandı olarak işaretle.
            done_count = @mutex.synchronize { @stages.length }
            @preflight[:stages].each_with_index do |cfg, idx|
              next if idx < done_count
              skipped = {
                index: idx, concurrency: cfg[:concurrency].to_i, duration_sec: cfg[:duration_sec].to_i,
                status: 'skipped', skipped: true, started_at: nil, ended_at: nil,
                total_requests: 0, responses: 0, connection_errors: 0,
                connection_error_rate: 0.0, status_counts: {}, status_distribution: {},
                latency: { avg_ms: nil, min_ms: nil, p95_ms: nil, max_ms: nil },
                samples: [], waf_detected: false, challenge_detected: false,
                protection_markers: [], stopped_early: false,
                stop_reason: @protection_detected ? 'protection_detected' : 'cancelled',
                skipped_reason: @protection_detected ? 'waf_or_captcha_detected' : 'cancelled'
              }
              @mutex.synchronize do
                @stages << skipped
                @live_stage = nil
              end
            end
            totals = current_totals
            if cancelled?
              finish_result('cancelled')
            elsif totals[:total_requests].to_i.zero?
              finish_result('failed',
                            'Hiç HTTP isteği denenemedi (toplam 0 istek); test tamamlanmış sayılmaz.',
                            'no_requests_attempted')
            elsif totals[:responses].to_i.zero?
              finish_result('failed',
                            "Hiçbir HTTP yanıtı alınamadı (#{totals[:connection_errors].to_i} bağlantı hatası); test tamamlanmış sayılmaz.",
                            'no_http_responses')
            else
              finish_result('completed')
            end
          rescue => e
            finish_result('error', "#{e.class}: #{e.message.to_s[0, 240]}")
          ensure
            stop_metrics_poller(metrics_thread)
            @mutex.synchronize { @metrics_thread = nil if @metrics_thread.equal?(metrics_thread) }
          end
        end

        def snapshot
          @mutex.synchronize do
            live = @live_stage ? summarize_stage(@live_stage, include_samples: true) : nil
            result = @result if @finished
            {
              run_id: @id,
              status: @finished ? @result[:status] : @status,
              target_url: @preflight[:target_url],
              host: @preflight[:host],
              preflight: @preflight,
              started_at: @started_at,
              finished_at: @finished_at,
              elapsed_sec: @started_mono ? (Process.clock_gettime(Process::CLOCK_MONOTONIC) - @started_mono).round(2) : 0.0,
              stages_completed: @stages.map { |s| s.reject { |k, _| k == :samples } },
              live_stage: live,
              timeline: @timeline.last(600),
              totals: @finished ? @result[:totals] : current_totals,
              metrics: @finished ? @result[:metrics] : {
                enabled: @metrics_cfg[:enabled] || !@metrics_fetcher.nil?,
                configure_error: @metrics_cfg[:error],
                samples: @metrics_mutex.synchronize { @metrics_samples.last(120).map(&:dup) }
              },
              warnings: @warnings,
              protection_detected: @protection_detected,
              protection_markers: @protection_markers.uniq.first(20),
              stopped_reason: @stop_reason || (@protection_detected ? 'waf_or_captcha_detected' : nil),
              reason: @finished ? @result[:reason] : nil,
              error: @finished ? @result[:error] : nil,
              note: @finished ? @result[:note] : nil,
              cancelled: @cancel,
              simulated: false,
              safety_note: SAFETY_NOTE,
              source: 'controlled_load_harness'
            }.compact
          end
        end

        private

        def cancelled?
          @mutex.synchronize { @cancel }
        end

        def run_stage(stage)
          @mutex.synchronize do
            @stage_abort = false
            stage[:sealed] = false
          end
          # İşçi oluşturma + kayıt aynı kilit altında: acil durdurma anındaki
          # anlık görüntü hiçbir canlı işçiyi kaçırmaz ve iptalden sonra yeni
          # işçi başlamaz.
          workers = @mutex.synchronize do
            if @cancel || @stage_abort
              []
            else
              created = Array.new(stage[:concurrency]) do
                Thread.new do
                  http = nil
                  begin
                    loop do
                      break unless worker_active?(stage)
                      break if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= stage[:started_mono] + stage[:duration_sec]
                      break unless @rate_limiter.acquire(-> { !worker_active?(stage) })

                      unless http
                        begin
                          http = build_http
                          http.start
                        rescue => e
                          http = nil
                          record_request(stage, nil, 0.0, "#{e.class}: #{e.message.to_s[0, 120]}", { waf: false, challenge: false, markers: [] })
                          next
                        end
                        # Bağlantı kurulurken acil durdurma geldiyse istek gönderme.
                        break unless worker_active?(stage)
                      end
                      break unless worker_active?(stage)
                      t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
                      begin
                        status_code, headers, body, connected = perform_request(http)
                        latency_ms = ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) * 1000.0).round(2)
                        protection = detect_protection(body, headers, status_code)
                        record_request(stage, status_code, latency_ms, nil, protection)
                      rescue => e
                        latency_ms = ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) * 1000.0).round(2)
                        begin
                          http.finish if http&.started?
                        rescue
                          nil
                        end
                        http = nil
                        record_request(stage, nil, latency_ms, "#{e.class}: #{e.message.to_s[0, 120]}", { waf: false, challenge: false, markers: [] })
                      end
                    end
                  ensure
                    begin
                      http.finish if http&.started?
                    rescue
                      nil
                    end
                  end
                end
              end
              @worker_threads.concat(created)
              created
            end
          end
          deadline = stage[:started_mono] + stage[:duration_sec]
          drain_deadline = nil
          loop do
            alive = workers.select(&:alive?)
            break if alive.empty?
            if cancelled? || @mutex.synchronize { @stage_abort }
              @mutex.synchronize { stage[:sealed] = true }
              terminate_workers(workers, 0.3)
              break
            end
            now = Process.clock_gettime(Process::CLOCK_MONOTONIC)
            if now >= deadline
              drain_deadline ||= now + 1.5
              if now >= drain_deadline
                @mutex.synchronize { stage[:sealed] = true }
                terminate_workers(workers, 0.3)
                break
              end
            end
            wait_until = now >= deadline ? drain_deadline : deadline
            sleep([[wait_until - now, 0.05].min, 0.005].max)
          end
          @mutex.synchronize do
            @worker_threads -= workers
            stage[:sealed] = true
            stage[:ended_at] = Time.now.utc.iso8601
            stage[:status] = if stage[:waf_detected] || stage[:challenge_detected]
                               'protection_detected'
                             elsif @cancel
                               'cancelled'
                             elsif stage[:total_requests].to_i.zero? || stage[:responses].to_i.zero?
                               'failed'
                             else
                               'completed'
                             end
            stage[:stopped_early] = %w[protection_detected cancelled].include?(stage[:status])
            stage[:stop_reason] ||= @stop_reason if @cancel
          end
        end

        def worker_active?(stage)
          @mutex.synchronize { !@cancel && !@stage_abort && !stage[:sealed] }
        end

        # İşçileri topluca sonlandır; toplam bekleme süresi tek bir üst sınırla
        # kısıtlanır, böylece yüzlerce işçi olsa da acil durdurma gecikmez.
        def terminate_workers(workers, grace = 0.3)
          alive = workers.select(&:alive?)
          return if alive.empty?
          @mutex.synchronize { @stopped_worker_threads += alive.length }
          alive.each { |t| t.kill if t.alive? }
          deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + grace.to_f
          alive.each do |t|
            remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
            break if remaining <= 0
            t.join(remaining)
          end
        end

        # Acil durdurma için canlı iş parçacığı anlık görüntüsü.
        def emergency_stop_handles
          @mutex.synchronize do
            {
              run_thread: (@run_thread if @run_thread && @run_thread.alive?),
              workers: @worker_threads.select(&:alive?),
              metrics_thread: (@metrics_thread if @metrics_thread && @metrics_thread.alive?),
              stopped_workers_before: @stopped_worker_threads
            }
          end
        end

        def liveness_after_stop
          @mutex.synchronize do
            {
              finished: @finished,
              status: @finished ? @result[:status] : @status,
              run_alive: !!(@run_thread && @run_thread.alive?),
              workers_alive: @worker_threads.count { |t| t.alive? },
              metrics_alive: !!(@metrics_thread && @metrics_thread.alive?),
              stopped_workers: @stopped_worker_threads
            }
          end
        end

        # Süre dolduysa kalan işçi/runner ipliklerini sınırlı sürede sonlandır.
        def force_terminate_threads!(grace = 0.2)
          deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + grace.to_f
          threads = []
          workers_to_kill = []
          @mutex.synchronize do
            threads << @run_thread if @run_thread && @run_thread.alive? && @run_thread != Thread.current
            workers_to_kill = @worker_threads.select(&:alive?)
            threads.concat(workers_to_kill)
            threads << @metrics_thread if @metrics_thread && @metrics_thread.alive? && @metrics_thread != Thread.current
          end
          unless workers_to_kill.empty?
            @mutex.synchronize { @stopped_worker_threads += workers_to_kill.length }
          end
          threads.uniq.each { |t| t.kill if t.alive? }
          threads.uniq.each do |t|
            remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
            break if remaining <= 0
            t.join(remaining) if t.alive?
          end
        end

        def force_finish_cancelled!(reason = 'emergency_stop')
          already = @mutex.synchronize do
            @cancel = true
            @stop_reason ||= reason
            @finished
          end
          return @result if already
          finish_result('cancelled')
        end

        public :emergency_stop_handles, :liveness_after_stop,
               :force_terminate_threads!, :force_finish_cancelled!

        def build_http
          uri = URI.parse(@preflight[:target_url])
          http = InterruptibleHTTP.new(uri.host, uri.port)
          http.use_ssl = uri.scheme == 'https'
          if http.use_ssl?
            # Yük testi hedefi yetkili/allowlist sınırlıdır; sertifika denetimi MITM modülünün işidir.
            http.verify_mode = OpenSSL::SSL::VERIFY_NONE
          end
          http.open_timeout = REQUEST_TIMEOUT_SEC
          http.read_timeout = REQUEST_TIMEOUT_SEC
          http.write_timeout = REQUEST_TIMEOUT_SEC if http.respond_to?(:write_timeout=)
          http.keep_alive_timeout = 2
          http
        end

        def perform_request(http)
          uri = URI.parse(@preflight[:target_url])
          req = Net::HTTP::Get.new(uri.request_uri.to_s.empty? ? '/' : uri.request_uri)
          req['User-Agent'] = 'NetAnalyzer-LoadHarness/1.0 (authorized controlled test)'
          req['Accept'] = '*/*'
          status_code = nil
          headers = {}
          body = String.new(encoding: Encoding::BINARY)
          http.request(req) do |res|
            status_code = res.code.to_i
            headers = res.to_hash || {}
            res.read_body do |chunk|
              if body.bytesize < MAX_BODY_BYTES
                body << chunk.byteslice(0, MAX_BODY_BYTES - body.bytesize).to_s
              end
            end
          end
          [status_code, headers, body.force_encoding('UTF-8').scrub('?'), true]
        end

        def detect_protection(body, headers, status_code)
          text = body.to_s.downcase
          markers = []
          WAF_PATTERNS.each { |re| markers << "waf:#{re.source[0, 24]}" if text.match?(re) }
          CHALLENGE_PATTERNS.each { |re| markers << "challenge:#{re.source[0, 24]}" if text.match?(re) }
          if status_code == 429 && (text.include?('rate') || text.include?('limit') || text.include?('too many'))
            markers << 'status:429_rate_limit'
          end
          cf_mitigated = headers.any? { |k, v| k.to_s.downcase == 'cf-mitigated' && Array(v).any? }
          markers << 'header:cf-mitigated' if cf_mitigated
          waf = markers.any? { |m| m.start_with?('waf:', 'status:', 'header:') }
          challenge = markers.any? { |m| m.start_with?('challenge:') }
          { waf: waf, challenge: challenge, markers: markers.uniq }
        end

        def record_request(stage, status_code, latency_ms, error, protection)
          now_mono = Process.clock_gettime(Process::CLOCK_MONOTONIC)
          second = [(now_mono - stage[:started_mono]).floor, 0].max
          @mutex.synchronize do
            return false if @cancel || stage[:sealed]
            stage[:total_requests] += 1
            if status_code
              stage[:responses] += 1
              stage[:status_counts][status_code.to_s] += 1
            else
              stage[:connection_errors] += 1
            end
            stage[:latencies] << latency_ms
            stage[:latencies].shift if stage[:latencies].length > 200_000
            bucket = (stage[:buckets][second] ||= {
              second: second, latencies: [], status_counts: Hash.new(0),
              connection_errors: 0, total: 0, waf_hits: 0
            })
            bucket[:total] += 1
            bucket[:latencies] << latency_ms
            if status_code
              bucket[:status_counts][status_code.to_s] += 1
            else
              bucket[:connection_errors] += 1
            end
            if protection && (protection[:waf] || protection[:challenge])
              bucket[:waf_hits] += 1
              stage[:waf_detected] = true if protection[:waf]
              stage[:challenge_detected] = true if protection[:challenge]
              stage[:protection_markers] = (stage[:protection_markers] + Array(protection[:markers])).uniq.first(20)
              @protection_detected = true
              @protection_markers = (@protection_markers + Array(protection[:markers])).uniq.first(20)
              @stage_abort = true
              @stop_reason ||= 'waf_or_captcha_detected'
              stage[:stop_reason] ||= 'waf_or_captcha_detected'
            end
          end
        end

        def finalize_stage(stage)
          summary = summarize_stage(stage, include_samples: true)
          @mutex.synchronize do
            stage[:latencies] = []
            stage[:buckets] = {}
          end
          summary
        end

        def percentile(sorted, p)
          return nil if sorted.empty?
          idx = ((sorted.length - 1) * p).round
          sorted[[idx, sorted.length - 1].min]
        end

        def latency_stats(values)
          vals = Array(values).map(&:to_f).reject(&:nan?)
          return { avg_ms: nil, min_ms: nil, p95_ms: nil, max_ms: nil } if vals.empty?
          sorted = vals.sort
          {
            avg_ms: (vals.sum / vals.length).round(2),
            min_ms: sorted.first.round(2),
            p95_ms: percentile(sorted, 0.95).round(2),
            max_ms: sorted.last.round(2)
          }
        end

        def summarize_stage(stage, include_samples: false)
          total = stage[:total_requests].to_i
          errors = stage[:connection_errors].to_i
          status_counts = stage[:status_counts].is_a?(Hash) ? stage[:status_counts] : {}
          distribution = {}
          %w[200 429 503].each { |code| distribution[code] = status_counts[code].to_i }
          distribution['other'] = status_counts.reject { |k, _| %w[200 429 503].include?(k.to_s) }.values.sum
          out = {
            index: stage[:index],
            concurrency: stage[:concurrency],
            duration_sec: stage[:duration_sec],
            status: stage[:status],
            started_at: stage[:started_at],
            ended_at: stage[:ended_at],
            total_requests: total,
            responses: stage[:responses].to_i,
            connection_errors: errors,
            connection_error_rate: total.positive? ? (errors.to_f / total).round(4) : 0.0,
            status_counts: status_counts.each_with_object({}) { |(k, v), h| h[k.to_s] = v.to_i },
            status_distribution: distribution,
            latency: latency_stats(stage[:latencies]),
            waf_detected: !!stage[:waf_detected],
            challenge_detected: !!stage[:challenge_detected],
            protection_detected: !!(stage[:waf_detected] || stage[:challenge_detected]),
            protection_markers: Array(stage[:protection_markers]),
            stopped_early: !!stage[:stopped_early],
            stop_reason: stage[:stop_reason],
            skipped: !!stage[:skipped]
          }
          out[:samples] = samples_from_buckets(stage) if include_samples
          out
        end

        def samples_from_buckets(stage)
          buckets = stage[:buckets].is_a?(Hash) ? stage[:buckets] : {}
          started = begin
            Time.iso8601(stage[:started_at].to_s)
          rescue
            Time.now.utc
          end
          buckets.keys.sort.map do |sec|
            b = buckets[sec]
            status_counts = b[:status_counts] || {}
            distribution = {}
            %w[200 429 503].each { |code| distribution[code] = status_counts[code].to_i }
            distribution['other'] = status_counts.reject { |k, _| %w[200 429 503].include?(k.to_s) }.values.sum
            total = b[:total].to_i
            errors = b[:connection_errors].to_i
            {
              second: sec,
              at: (started + sec.to_f).utc.iso8601,
              total_requests: total,
              connection_errors: errors,
              connection_error_rate: total.positive? ? (errors.to_f / total).round(4) : 0.0,
              status_distribution: distribution,
              latency: latency_stats(b[:latencies]),
              waf_hits: b[:waf_hits].to_i
            }
          end
        end

        def current_totals
          totals = { total_requests: 0, responses: 0, connection_errors: 0, status_counts: {}, connection_error_rate: 0.0 }
          items = @stages + (@live_stage ? [@live_stage] : [])
          items.each do |s|
            totals[:total_requests] += s[:total_requests].to_i
            totals[:responses] += s[:responses].to_i
            totals[:connection_errors] += s[:connection_errors].to_i
            (s[:status_counts] || {}).each { |k, v| totals[:status_counts][k.to_s] = totals[:status_counts][k.to_s].to_i + v.to_i }
          end
          totals[:connection_error_rate] = totals[:total_requests].positive? ? (totals[:connection_errors].to_f / totals[:total_requests]).round(4) : 0.0
          totals
        end

        def finish_result(final_status, error = nil, reason = nil)
          @mutex.synchronize do
            @finished_at = Time.now.utc.iso8601
            @finished = true
            @status = final_status
            note = protection_detected_note(final_status, reason)
            @result = {
              status: final_status,
              run_id: @id,
              target: @preflight[:target_url],
              url: @preflight[:target_url],
              host: @preflight[:host],
              started_at: @started_at,
              finished_at: @finished_at,
              elapsed_sec: @started_mono ? (Process.clock_gettime(Process::CLOCK_MONOTONIC) - @started_mono).round(2) : 0.0,
              stages: @stages,
              timeline: @timeline.last(600),
              totals: current_totals,
              metrics: {
                enabled: @metrics_cfg[:enabled] || !@metrics_fetcher.nil?,
                configure_error: @metrics_cfg[:error],
                source: @metrics_cfg[:source],
                samples: @metrics_mutex.synchronize { @metrics_samples.last(600).map(&:dup) },
                note: 'CPU/bellek yalnızca gerçek Prometheus/Grafana API yanıtı varsa eklenir; yoksa boş kalır.'
              },
              protection_detected: @protection_detected,
              protection_markers: @protection_markers.uniq.first(20),
              stopped_reason: @stop_reason || (@protection_detected ? 'waf_or_captcha_detected' : nil),
              warnings: @warnings,
              error: error,
              reason: reason,
              simulated: false,
              source: 'controlled_load_harness',
              safety_note: SAFETY_NOTE,
              note: note
            }.compact
          end
          @result
        end

        def protection_detected_note(final_status = nil, reason = nil)
          if @protection_detected
            'Bir veya daha fazla aşamada WAF/CAPTCHA/challenge yanıtı gerçek HTTP yanıtından algılandı; aşama işaretlendi ve test güvenli biçimde durduruldu.'
          elsif final_status == 'cancelled' || @cancel
            'Test operatör tarafından durduruldu; kısmi gerçek ölçümler korunur.'
          elsif final_status == 'failed' && reason == 'no_requests_attempted'
            'Hiçbir HTTP isteği denenemedi (toplam 0 istek); test tamamlanmış sayılmadı ve sonuç/kanıt üretilmedi.'
          elsif final_status == 'failed'
            'Bağlantı denemeleri başarısız oldu ve hiçbir HTTP yanıtı alınamadı; test tamamlanmış sayılmadı, sahte sonuç üretilmedi.'
          elsif final_status == 'error'
            'Test çalışması hata ile sonlandı; tamamlanmış sayılmadı, sahte sonuç üretilmedi.'
          else
            'Tüm aşamalar gerçek HTTP istekleriyle tamamlandı.'
          end
        end

        def normalize_metrics_cfg(metrics)
          return { enabled: false, source: nil, error: nil } if metrics.nil?
          cfg = metrics.is_a?(Hash) ? metrics : {}
          url = (cfg['url'] || cfg[:url] || cfg['prometheus_url'] || cfg[:prometheus_url] ||
                 cfg['grafana_url'] || cfg[:grafana_url]).to_s.strip
          return { enabled: false, source: nil, error: nil } if url.empty?
          allow = LoadHarness.load_metrics_allowlist
          unless allow[:loaded]
            return { enabled: false, source: nil, error: 'metrics_allowlist_unavailable', raw: cfg }
          end
          uri = begin
            URI.parse(url)
          rescue URI::InvalidURIError
            nil
          end
          ok = uri && %w[http https].include?(uri.scheme.to_s.downcase) && !uri.host.to_s.empty? &&
               !uri.userinfo && !LoadHarness.blocked_host?(uri.host) && !LoadHarness.resolve_blocked?(uri.host) &&
               LoadHarness.host_allowed?(uri.host, allow[:allowed_hosts])
          unless ok
            return { enabled: false, source: nil, error: 'metrics_url_not_allowed', raw: cfg }
          end
          grafana = !(cfg['grafana_url'] || cfg[:grafana_url]).to_s.strip.empty?
          { enabled: true, source: grafana ? 'grafana_api' : 'prometheus_api',
            url: uri.to_s, config: cfg, error: nil }
        end

        def start_metrics_poller
          Thread.new do
            loop do
              break if cancelled?
              break if @mutex.synchronize { @finished }
              sample = begin
                if @metrics_fetcher
                  @metrics_fetcher.call(@metrics_cfg[:config] || @metrics_cfg)
                else
                  LoadHarness.fetch_metrics(@metrics_cfg[:config] || @metrics_cfg)
                end
              rescue => e
                { at: Time.now.utc.iso8601, cpu_percent: nil, memory_percent: nil, error: "#{e.class}: #{e.message.to_s[0, 120]}" }
              end
              sample = sample.is_a?(Hash) ? sample : { at: Time.now.utc.iso8601, cpu_percent: nil, memory_percent: nil, error: 'invalid_metrics_sample' }
              sample[:at] ||= Time.now.utc.iso8601
              @metrics_mutex.synchronize do
                @metrics_samples << sample
                @metrics_samples.shift while @metrics_samples.length > 600
              end
              waited = 0.0
              while waited < 1.0
                break if cancelled? || @mutex.synchronize { @finished }
                sleep 0.05
                waited += 0.05
              end
            end
          end
        end

        def stop_metrics_poller(thread)
          return unless thread
          thread.join(0.3)
          return unless thread.alive?
          thread.kill
          thread.join(0.1)
        end
      end
    end
  end
end
