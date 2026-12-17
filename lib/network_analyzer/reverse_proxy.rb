# lib/network_analyzer/reverse_proxy.rb
#
# Ters proxy / proxy araçları bölümü (güvenli yerel yardımcı).
# - Sistemde kurulu nginx/caddy/haproxy/mitmproxy/socat/traefik binary'lerini
#   gerçekten arar; yoksa uydurma yol/sürüm üretmez.
# - Güvenli yapılandırma planı üretir: dinleme adresi DAİMA 127.0.0.1.
# - Yerleşik sabit-hedefli ters proxy'yi ayrı Ruby süreci olarak başlatır
#   (açık/forward proxy değildir; CONNECT reddedilir; upstream sabittir).
# - Upstream hedefi AuthzScope 'scan' kapsamından + consent/authorized
#   onayından geçer. Cloud metadata / link-local adresler her zaman reddedilir.
# - Her başlatma/durdurma audit log'a yazılır.

require 'json'
require 'tmpdir'
require 'securerandom'
require 'rbconfig'
require 'open3'
require 'timeout'
require 'socket'
require 'ipaddr'
require 'resolv'
require 'fileutils'
require_relative 'executable_finder'

module NetworkAnalyzer
  module ReverseProxy
    LISTEN_HOST = '127.0.0.1'
    WORKER_PATH = File.expand_path('reverse_proxy_worker.rb', __dir__)
    TOOLS = {
      'nginx' => { args: ['-v'], note: 'Ters proxy / web sunucusu' },
      'caddy' => { args: ['version'], note: 'Otomatik TLS destekli ters proxy' },
      'haproxy' => { args: ['-v'], note: 'TCP/HTTP yük dengeleyici' },
      'mitmproxy' => { args: ['--version'], note: 'İnceleme proxy\'si (yalnızca yetkili test)' },
      'socat' => { args: ['-V'], note: 'Basit TCP yönlendirici' },
      'traefik' => { args: ['version'], note: 'Container dostu ters proxy' }
    }.freeze
    BLOCKED_HOSTNAMES = %w[metadata.google.internal metadata.goog instance-data instance-data.ec2.internal
                           metadata.azure.com 169.254.169.254].freeze
    BLOCKED_IPS = ['169.254.169.254', 'fd00:ec2::254', '100.100.100.200'].freeze
    MAX_BODY_BYTES = 2_097_152
    TRUTHY = [true, 1, '1', 'true', 'yes', 'on', 'evet'].freeze

    class << self
      def truthy?(value)
        v = value.is_a?(String) ? value.strip.downcase : value
        TRUTHY.include?(v)
      end

      # Yapılandırma doğrulaması. `scope_check` testlerde enjekte edilebilir;
      # varsayılan AuthzScope.authorized?(host, 'scan') ile fail-closed çalışır.
      def validate_config(input, scope_check: nil)
        data = input.is_a?(Hash) ? input : {}
        unless truthy?(data['consent'] || data[:consent]) && truthy?(data['authorized'] || data[:authorized])
          return { ok: false, status: 'denied', error: 'consent_required',
                   reason: 'consent_required', detail: 'consent=true ve authorized=true zorunludur', simulated: false }
        end

        host = (data['upstream_host'] || data[:upstream_host]).to_s.strip
        host_error = validate_host(host)
        return { ok: false, status: 'error', reason: host_error, simulated: false } if host_error

        scheme = (data['upstream_scheme'] || data[:upstream_scheme] || 'http').to_s.strip.downcase
        return { ok: false, status: 'error', reason: 'invalid_upstream_scheme', simulated: false } unless %w[http https].include?(scheme)

        upstream_port = parse_port(data['upstream_port'] || data[:upstream_port], default: scheme == 'https' ? 443 : 80)
        return { ok: false, status: 'error', reason: 'invalid_upstream_port', simulated: false } unless upstream_port

        listen_port = parse_port(data['listen_port'] || data[:listen_port], default: 8088, min: 1024, max: 65_535)
        return { ok: false, status: 'error', reason: 'invalid_listen_port', simulated: false } unless listen_port
        if host_loopback?(host) && upstream_port == listen_port
          return { ok: false, status: 'error', reason: 'listen_port_conflicts_upstream', simulated: false }
        end

        checker = scope_check || lambda do |h|
          if defined?(NetworkAnalyzer::AuthzScope)
            allowed, = NetworkAnalyzer::AuthzScope.authorized?(h, 'scan')
            allowed
          else
            false
          end
        end
        allowed = begin
          checker.call(host) ? true : false
        rescue StandardError
          false
        end
        unless allowed
          return { ok: false, status: 'denied', reason: 'target_out_of_scope',
                   detail: "Upstream hedefi (#{host}) AuthzScope 'scan' kapsamında değil",
                   target: host, simulated: false }
        end

        {
          ok: true,
          status: 'completed',
          simulated: false,
          config: {
            listen_host: LISTEN_HOST,
            listen_port: listen_port,
            upstream_scheme: scheme,
            upstream_host: host,
            upstream_port: upstream_port,
            max_body_bytes: MAX_BODY_BYTES
          }
        }
      end

      def validate_host(host)
        h = host.to_s
        return 'upstream_host_required' if h.empty?
        return 'invalid_upstream_host' if h.length > 253
        return 'invalid_upstream_host' if h.match?(/[\s\/\\@?#\x00-\x1f\x7f]/)
        return 'invalid_upstream_host' if h.include?('://')
        return 'upstream_blocked_metadata' if BLOCKED_HOSTNAMES.include?(h.downcase)

        ip = begin
          IPAddr.new(h)
        rescue IPAddr::InvalidAddressError
          nil
        end
        if ip
          return 'invalid_upstream_host' unless ip.ipv4? || ip.ipv6?
          return 'upstream_blocked_metadata' if BLOCKED_IPS.include?(h)
          if ip.ipv6? && ip.to_i >= 0
            # IPv4-mapped IPv6 (::ffff:169.254.169.254) kontrolü
            if h.downcase.include?('ffff:')
              mapped = h.split(':').last
              return 'upstream_blocked_metadata' if BLOCKED_IPS.include?(mapped)
            end
          end
          return 'upstream_not_allowed_address' if blocked_ip?(ip)
          return nil
        end
        return 'invalid_upstream_host' unless h.match?(/\A[a-zA-Z0-9]([a-zA-Z0-9\-\.]*[a-zA-Z0-9])?\z/)
        # Hostname'i çözerek metadata/link-local adrese yönlenmesini engelle.
        addresses = begin
          Resolv.getaddresses(h)
        rescue StandardError
          []
        end
        return 'upstream_unresolvable' if addresses.empty? && !%w[localhost].include?(h.downcase)
        addresses.each do |addr|
          ip2 = begin
            IPAddr.new(addr)
          rescue StandardError
            nil
          end
          next unless ip2
          return 'upstream_blocked_metadata' if BLOCKED_IPS.include?(addr)
          return 'upstream_not_allowed_address' if blocked_ip?(ip2)
        end
        nil
      end

      def plan(input, scope_check: nil)
        checked = validate_config(input, scope_check: scope_check)
        return checked unless checked[:ok]
        cfg = checked[:config]
        engine = (input.is_a?(Hash) ? (input['engine'] || input[:engine]) : nil).to_s.strip.downcase
        engine = 'builtin' if engine.empty?
        return { status: 'error', reason: 'unsupported_engine', engine: engine, simulated: false } unless
          %w[builtin nginx caddy haproxy socat].include?(engine)

        upstream = "#{cfg[:upstream_scheme]}://#{cfg[:upstream_host]}:#{cfg[:upstream_port]}"
        listen = "#{LISTEN_HOST}:#{cfg[:listen_port]}"
        snippets = {
          'builtin' => {
            description: 'NetAnalyzer yerleşik sabit-hedefli HTTP ters proxy çalışanı (Ruby)',
            listen: listen,
            upstream: upstream,
            command: "#{RbConfig.ruby} #{WORKER_PATH} <config.json>",
            safety: 'Yalnızca 127.0.0.1 dinler; tek sabit upstream; CONNECT ve mutlak URL reddedilir; açık proxy değildir.'
          },
          'nginx' => {
            description: 'nginx ters proxy bloğu',
            listen: listen,
            upstream: upstream,
            config: <<~NGINX
              server {
                  listen #{LISTEN_HOST}:#{cfg[:listen_port]};
                  server_name _;
                  client_max_body_size 2m;
                  location / {
                      proxy_pass #{upstream};
                      proxy_http_version 1.1;
                      proxy_set_header Host $host;
                      proxy_set_header X-Forwarded-For $remote_addr;
                      proxy_set_header X-Forwarded-Proto $scheme;
                  }
              }
            NGINX
          },
          'caddy' => {
            description: 'Caddyfile ters proxy bloğu',
            listen: listen,
            upstream: upstream,
            config: <<~CADDY
              {
                  auto_https off
              }
              http://#{LISTEN_HOST}:#{cfg[:listen_port]} {
                  bind #{LISTEN_HOST}
                  reverse_proxy #{upstream}
              }
            CADDY
          },
          'haproxy' => {
            description: 'HAProxy frontend/backend bloğu',
            listen: listen,
            upstream: upstream,
            config: <<~HAPROXY
              frontend netanalyzer_local
                  bind #{LISTEN_HOST}:#{cfg[:listen_port]}
                  default_backend netanalyzer_upstream

              backend netanalyzer_upstream
                  server upstream1 #{cfg[:upstream_host]}:#{cfg[:upstream_port]} check
            HAPROXY
          },
          'socat' => {
            description: 'socat tek port TCP yönlendirme komutu',
            listen: listen,
            upstream: upstream,
            command: "socat TCP-LISTEN:#{cfg[:listen_port]},bind=#{LISTEN_HOST},reuseaddr,fork TCP:#{cfg[:upstream_host]}:#{cfg[:upstream_port]}"
          }
        }
        {
          status: 'completed',
          simulated: false,
          engine: engine,
          config: cfg,
          listen_host: LISTEN_HOST,
          listen_external: false,
          upstream_host: cfg[:upstream_host],
          upstream_port: cfg[:upstream_port],
          snippets: snippets,
          note: 'Plan yalnızca yapılandırma/komut metni üretir; seçilen araç kurulu değilse çalıştırılmaz.'
        }
      end

      def tool_status
        tools = TOOLS.each_with_object({}) do |(name, meta), out|
          path = NetworkAnalyzer::ExecutableFinder.find(name)
          version = path ? tool_version(path, meta[:args]) : nil
          out[name] = {
            available: !path.nil?,
            path: path,
            version: version,
            note: path ? meta[:note] : 'Kurulu değil (PATH/ExecutableFinder)'
          }
        end
        {
          status: 'ok',
          tools: tools,
          available_count: tools.count { |_k, v| v[:available] },
          builtin: { available: true, worker: WORKER_PATH, listen_host: LISTEN_HOST },
          policy: {
            listen_host: LISTEN_HOST,
            open_proxy: false,
            forward_proxy: false,
            ssrf_protection: 'fixed upstream + AuthzScope + metadata/link-local block',
            consent_required: true
          },
          simulated: false
        }
      end

      def status(runtime = nil)
        tools = tool_status
        running = runtime && runtime[:pid] && process_alive?(runtime[:pid])
        {
          status: 'ok',
          simulated: false,
          running: running ? true : false,
          runtime: running ? runtime.merge(listen_host: LISTEN_HOST) : (runtime ? runtime.merge(alive: false) : nil),
          tools: tools[:tools],
          available_count: tools[:available_count],
          builtin: tools[:builtin],
          policy: tools[:policy]
        }
      end

      def start(input, state: nil, mutex: nil, scope_check: nil, audit: nil)
        checked = validate_config(input, scope_check: scope_check)
        return checked unless checked[:ok]
        cfg = checked[:config]
        runtime = nil
        if state && mutex
          mutex.synchronize { runtime = state[:proxy_runtime] }
        end
        if runtime && runtime[:pid] && process_alive?(runtime[:pid])
          return { status: 'error', reason: 'proxy_already_running', runtime: runtime, simulated: false }
        end

        unless port_available?(cfg[:listen_port])
          return { status: 'error', reason: 'listen_port_in_use', listen_port: cfg[:listen_port], simulated: false }
        end

        config_path = File.join(Dir.tmpdir, "netanalyzer_proxy_#{Process.pid}_#{SecureRandom.hex(6)}.json")
        begin
          File.write(config_path, JSON.generate(cfg))
          pid = Process.spawn(RbConfig.ruby, WORKER_PATH, config_path,
                              out: File::NULL, err: File::NULL)
        rescue StandardError => e
          File.delete(config_path) rescue nil
          return { status: 'error', reason: 'proxy_spawn_failed', error: e.message.to_s[0, 160], simulated: false }
        end

        # Çalışanın gerçekten dinlemeye başlamasını doğrula.
        ready = wait_for_port(cfg[:listen_port], 3.0)
        alive = process_alive?(pid)
        unless ready && alive
          terminate_pid(pid)
          File.delete(config_path) rescue nil
          return { status: 'error', reason: 'proxy_start_failed', simulated: false,
                   detail: ready ? 'Çalışan süreç sonlandı' : 'Dinleme portu açılmadı' }
        end

        runtime_record = {
          pid: pid,
          worker: 'builtin',
          listen_host: LISTEN_HOST,
          listen_port: cfg[:listen_port],
          upstream_scheme: cfg[:upstream_scheme],
          upstream_host: cfg[:upstream_host],
          upstream_port: cfg[:upstream_port],
          started_at: Time.now.utc.iso8601,
          open_proxy: false
        }
        if state && mutex
          mutex.synchronize { state[:proxy_runtime] = runtime_record }
        end
        if audit
          begin
            audit.call(action: 'reverse_proxy_start', target: "#{cfg[:upstream_host]}:#{cfg[:upstream_port]}",
                       result: { listen: "#{LISTEN_HOST}:#{cfg[:listen_port]}", pid: pid, worker: 'builtin' })
          rescue StandardError
            nil
          end
        end
        {
          status: 'completed',
          simulated: false,
          running: true,
          runtime: runtime_record,
          note: 'Yerleşik ters proxy yalnızca 127.0.0.1 üzerinde dinliyor ve sabit upstream hedefine yönlendiriyor.'
        }
      end

      def stop(state: nil, mutex: nil, audit: nil)
        runtime = nil
        if state && mutex
          mutex.synchronize do
            runtime = state[:proxy_runtime]
            state[:proxy_runtime] = nil
          end
        end
        return { status: 'ok', stopped: false, reason: 'not_running', simulated: false } unless runtime && runtime[:pid]
        terminate_pid(runtime[:pid])
        if audit
          begin
            audit.call(action: 'reverse_proxy_stop', target: "#{runtime[:upstream_host]}:#{runtime[:upstream_port]}",
                       result: { listen: "#{LISTEN_HOST}:#{runtime[:listen_port]}", pid: runtime[:pid] })
          rescue StandardError
            nil
          end
        end
        { status: 'completed', stopped: true, runtime: runtime, simulated: false }
      end

      private

      def parse_port(value, default:, min: 1, max: 65_535)
        return default if value.nil? || value.to_s.strip.empty?
        text = value.to_s.strip
        return nil unless text.match?(/\A\d+\z/)
        port = text.to_i
        return nil unless port.between?(min, max)
        port
      end

      def host_loopback?(host)
        return true if %w[127.0.0.1 localhost ::1].include?(host.to_s.downcase)
        ip = IPAddr.new(host.to_s) rescue nil
        ip && ip.loopback?
      end

      def blocked_ip?(ip)
        return true if ip.ipv4? && ip.to_i == 0
        return true if ip.ipv6? && ip.to_i == 0
        return true if ip.link_local?
        return true if ip.ipv4? && IPAddr.new('169.254.0.0/16').include?(ip)
        return true if ip.ipv4? && IPAddr.new('100.64.0.0/10').include?(ip) && BLOCKED_IPS.include?(ip.to_s)
        return true if ip.ipv4? && IPAddr.new('224.0.0.0/4').include?(ip)
        return true if ip.ipv6? && IPAddr.new('ff00::/8').include?(ip)
        false
      rescue StandardError
        true
      end

      def tool_version(path, args)
        out = nil
        Timeout.timeout(3) do
          out, = Open3.capture2e(path, *Array(args))
        end
        text = out.to_s.lines.first.to_s.strip
        text.empty? ? 'bilinmiyor' : text[0, 120]
      rescue StandardError
        nil
      end

      def process_alive?(pid)
        return false unless pid.to_i > 0
        Process.kill(0, pid.to_i)
        true
      rescue Errno::ESRCH, Errno::EPERM
        false
      rescue StandardError
        false
      end

      def port_available?(port)
        server = TCPServer.new(LISTEN_HOST, port)
        server.close
        true
      rescue Errno::EADDRINUSE, Errno::EACCES
        false
      rescue StandardError
        false
      end

      def wait_for_port(port, timeout)
        deadline = Time.now + timeout.to_f
        while Time.now < deadline
          begin
            sock = TCPSocket.new(LISTEN_HOST, port)
            sock.close
            return true
          rescue StandardError
            sleep 0.05
          end
        end
        false
      end

      def terminate_pid(pid)
        pid = pid.to_i
        return if pid <= 0
        begin
          Process.kill('TERM', pid)
        rescue StandardError
          nil
        end
        deadline = Time.now + 2.0
        while Time.now < deadline
          break unless process_alive?(pid)
          sleep 0.05
        end
        if process_alive?(pid)
          begin
            Process.kill('KILL', pid)
          rescue StandardError
            nil
          end
        end
        begin
          Process.waitpid(pid)
        rescue StandardError
          nil
        end
      end
    end
  end
end
