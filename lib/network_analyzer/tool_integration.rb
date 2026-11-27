# lib/network_analyzer/tool_integration.rb
# Gerçek dış araç entegrasyonu (nmap / nuclei / masscan / nikto / testssl.sh).
# Araç yoksa fail-closed: available:false, hiçbir zaman sahte çıktı üretilmez.
# Tüm komutlar yetkili hedef içinkullanılmalıdır; scope kontrolü çağıran yapar.

require 'open3'
require 'json'
require 'timeout'
# REXML bundle'da bulunmayabileceği için nmap XML'i hafif regex ile ayrıştırırız.

module NetworkAnalyzer
  module ToolIntegration
    TOOLS = {
      'nmap'      => { args: '--version', parser: :nmap },
      'nuclei'    => { args: '-version', parser: :nuclei },
      'masscan'   => { args: '--version', parser: :masscan },
      'nikto'     => { args: '-Version', parser: :nikto },
      'testssl.sh'=> { args: '--version', parser: :testssl }
    }.freeze

    class << self
      def which(name)
        if Gem.win_platform?
          out = `where "#{name}" 2>NUL`.to_s.lines.map(&:strip).reject(&:empty?)
          out.first
        else
          out = `which "#{name}" 2>/dev/null`.to_s.strip
          out.empty? ? nil : out
        end
      rescue
        nil
      end

      def status
        TOOLS.keys.to_h do |name|
          path = which(name)
          [name, { available: !path.nil?, path: path, version: path ? version_of(name, path) : nil }]
        end.merge(
          note: 'Yalnızca sistemde gerçekten kurulu binary çalıştırılır; eksik araç için sahte çıktı üretilmez.'
        )
      end

      def version_of(name, path)
        args = TOOLS[name][:args]
        out, err, st = Open3.capture3("\"#{path}\" #{args}", timeout: 6)
        text = (out.to_s + err.to_s).lines.first.to_s.strip[0, 160]
        st.success? || !text.empty? ? text : nil
      rescue
        nil
      end

      # nmap: gerçek XML çıktısını ayrıştırır.
      def nmap(target, flags: '-sS -sV --open', timeout: 120, cancelled: nil)
        path = which('nmap')
        return unavailable('nmap', target) unless path
        clean_flags = sanitize_flags(flags)
        return error_result('nmap', target, 'unsafe_scan_flags') unless clean_flags
        cmd = "\"#{path}\" #{clean_flags} -oX - #{ShellWords.escape(target.to_s)}"
        stdout, stderr, parsed = run_command(cmd, timeout: timeout, cancelled: cancelled)
        if parsed[:cancelled]
          return { available: true, tool: 'nmap', target: target, command: cmd,
                   status: 'cancelled', cancelled: true, scan_flags: clean_flags,
                   verification: 'real_nmap_binary',
                   stderr_excerpt: stderr.to_s[0, 400] }
        end
        return merge_error(unavailable('nmap', target), stdout, stderr) unless parsed[:ok]
        {
          available: true, tool: 'nmap', target: target, command: cmd,
          raw_excerpt: stdout.to_s[0, 4000],
          hosts: parse_nmap_xml(stdout.to_s),
          summary: parse_nmap_summary(stdout.to_s),
          scan_flags: clean_flags,
          stderr_excerpt: stderr.to_s[0, 400],
          verification: 'real_nmap_binary'
        }
      rescue => e
        error_result('nmap', target, e.message)
      end

      # nuclei: gerçek JSONL çıktısını ayrıştırır (yalnızca kuruluysa).
      def nuclei(target, templates: nil, severity: nil, timeout: 180, cancelled: nil)
        path = which('nuclei')
        return unavailable('nuclei', target) unless path
        args = ['-target', ShellWords.escape(target), '-json']
        args += ['-t', ShellWords.escape(templates)] unless templates.to_s.empty?
        args += ['-severity', ShellWords.escape(severity)] unless severity.to_s.empty?
        cmd = "\"#{path}\" #{args.join(' ')}"
        stdout, stderr, parsed = run_command(cmd, timeout: timeout, cancelled: cancelled)
        return merge_error(unavailable('nuclei', target), stdout, stderr) unless parsed[:ok]
        findings = stdout.to_s.lines.filter_map do |line|
          begin
            j = JSON.parse(line)
            {
              template: j['template-id'], name: j['info'] && j['info']['name'],
              severity: j['info'] && j['info']['severity'],
              matched_at: j['matched-at'], curl: j['curl-command'],
              evidence: j['matched-response'] || j['extracted-results']
            }
          rescue
            nil
          end
        end
        {
          available: true, tool: 'nuclei', target: target, command: cmd,
          findings: findings, count: findings.length,
          raw_excerpt: stdout.to_s[0, 4000],
          stderr_excerpt: stderr.to_s[0, 400],
          verification: 'real_nuclei_binary'
        }
      rescue => e
        error_result('nuclei', target, e.message)
      end

      def masscan(target, ports: '1-1000', rate: 1000, timeout: 120, cancelled: nil)
        path = which('masscan')
        return unavailable('masscan', target) unless path
        cmd = "\"#{path}\" #{ShellWords.escape(target)} -p#{ShellWords.escape(ports.to_s)} --rate #{rate.to_i} -oJ -"
        stdout, stderr, parsed = run_command(cmd, timeout: timeout, cancelled: cancelled)
        return merge_error(unavailable('masscan', target), stdout, stderr) unless parsed[:ok]
        begin
          data = JSON.parse(stdout.to_s.empty? ? '[]' : stdout)
        rescue
          data = []
        end
        { available: true, tool: 'masscan', target: target, command: cmd,
          hosts: Array(data), raw_excerpt: stdout.to_s[0, 4000],
          verification: 'real_masscan_binary' }
      rescue => e
        error_result('masscan', target, e.message)
      end

      def testssl(host, port: 443, timeout: 180, cancelled: nil)
        path = which('testssl.sh') || which('testssl')
        return unavailable('testssl.sh', host) unless path
        cmd = "\"#{path}\" --json-pretty --ports #{port.to_i} #{ShellWords.escape(host)}"
        stdout, stderr, parsed = run_command(cmd, timeout: timeout, cancelled: cancelled)
        return merge_error(unavailable('testssl.sh', host), stdout, stderr) unless parsed[:ok]
        begin
          data = JSON.parse(stdout.to_s)
        rescue
          data = { raw: stdout.to_s[0, 4000] }
        end
        { available: true, tool: 'testssl.sh', target: host, command: cmd,
          findings: data, verification: 'real_testssl_binary' }
      rescue => e
        error_result('testssl.sh', host, e.message)
      end

      private

      def run_command(cmd, timeout:, cancelled: nil)
        out = +''
        err = +''
        ok = false
        was_cancelled = false
        begin
          Timeout.timeout(timeout) do
            Open3.popen3(cmd) do |_in, o, e, wait|
              t = Thread.new { o.each_char { |c| out << c } }
              te = Thread.new { e.each_char { |c| err << c } }
              if cancelled
                watcher = Thread.new do
                  loop do
                    if cancelled.call
                      was_cancelled = true
                      begin
                        if Gem.win_platform?
                          system("taskkill /T /F /PID #{wait.pid} > NUL 2>&1")
                        else
                          Process.kill('TERM', wait.pid) rescue nil
                        end
                      rescue
                      end
                      break
                    end
                    sleep 0.2
                  end
                end
              end
              t.join; te.join
              watcher&.kill
              ok = !was_cancelled && (wait.value.success? || !out.empty?)
            end
          end
        rescue Timeout::Error
          err << "\n[timeout after #{timeout}s]"
        end
        [out, err, { ok: ok, cancelled: was_cancelled }]
      end

      # Nmap argümanları yalnızca güvenli karakterlerden oluşmalı.
      # Kabuk meta karakterleri varsa komut hiç çalıştırılmaz.
      def sanitize_flags(flags)
        text = flags.to_s
        return nil unless text =~ /\A[A-Za-z0-9\s\-_.,:\/=@\[\]+]+\z/
        text.gsub(/\s+/, ' ').strip
      end

      def parse_nmap_xml(xml)
        return [] if xml.to_s.strip.empty?
        xml.to_s.scan(/<host\b.*?<\/host>/m).map do |block|
          addresses = block.scan(/<address\b([^>]*)\/?>/).flatten.map do |attrs|
            {
              address: attrs[/addr="([^"]+)"/, 1].to_s,
              type: attrs[/addrtype="([^"]+)"/, 1].to_s,
              vendor: attrs[/vendor="([^"]+)"/, 1].to_s
            }
          end
          hostnames = block.scan(/<hostname\b([^>]*)\/?>/).flatten.map do |attrs|
            { name: attrs[/name="([^"]+)"/, 1].to_s, type: attrs[/type="([^"]+)"/, 1].to_s }
          end
          ports = block.scan(/<port\b([^>]*)>(.*?)<\/port>/m).map do |attrs, body|
            svc = body[/<service\b([^>]*)\/?>/, 1].to_s
            scripts = body.scan(/<script\b([^>]*?)(?:\/>|>(.*?)<\/script>)/m).map do |sattrs, sbody|
              {
                id: sattrs[/id="([^"]+)"/, 1].to_s,
                output: (sbody || sattrs[/output="([^"]+)"/, 1]).to_s[0, 500]
              }
            end
            {
              protocol: attrs[/proto="([^"]+)"/, 1].to_s,
              port: attrs[/portid="(\d+)"/, 1].to_i,
              state: body[/<state\b[^>]*\bstate="([^"]+)"/, 1].to_s,
              reason: body[/<state\b[^>]*\breason="([^"]+)"/, 1].to_s,
              service: svc[/name="([^"]+)"/, 1].to_s,
              product: svc[/product="([^"]+)"/, 1].to_s,
              version: svc[/version="([^"]+)"/, 1].to_s,
              extrainfo: svc[/extrainfo="([^"]+)"/, 1].to_s,
              method: svc[/method="([^"]+)"/, 1].to_s,
              conf: svc[/conf="([^"]+)"/, 1].to_s,
              cpe: body.scan(/<cpe>([^<]+)<\/cpe>/).flatten,
              scripts: scripts
            }
          end
          os_matches = block.scan(/<osmatch\b([^>]*)\/?>/).flatten.map do |attrs|
            { name: attrs[/name="([^"]+)"/, 1].to_s, accuracy: attrs[/accuracy="(\d+)"/, 1].to_i }
          end
          os_classes = block.scan(/<osclass\b([^>]*)\/?>/).flatten.map do |attrs|
            {
              type: attrs[/type="([^"]+)"/, 1].to_s,
              vendor: attrs[/vendor="([^"]+)"/, 1].to_s,
              family: attrs[/osfamily="([^"]+)"/, 1].to_s,
              generation: attrs[/osgen="([^"]+)"/, 1].to_s,
              accuracy: attrs[/accuracy="(\d+)"/, 1].to_i
            }
          end
          trace = block.scan(/<hop\b([^>]*)\/?>/).flatten.map do |attrs|
            {
              ttl: attrs[/ttl="(\d+)"/, 1].to_i,
              rtt: attrs[/rtt="([^"]+)"/, 1].to_f,
              ip: attrs[/ipaddr="([^"]+)"/, 1].to_s,
              host: attrs[/host="([^"]+)"/, 1].to_s
            }
          end
          host_scripts = block.scan(/<hostscript\b.*?<\/hostscript>/m).flat_map do |section|
            section.scan(/<script\b([^>]*?)(?:\/>|>(.*?)<\/script>)/m).map do |attrs, body|
              { id: attrs[/id="([^"]+)"/, 1].to_s,
                output: (body || attrs[/output="([^"]+)"/, 1]).to_s[0, 500] }
            end
          end
          {
            status: block[/<status\b[^>]*\bstate="([^"]+)"/, 1].to_s,
            addresses: addresses,
            hostnames: hostnames,
            ports: ports,
            os_matches: os_matches,
            os_classes: os_classes,
            trace: trace,
            host_scripts: host_scripts
          }
        end
      rescue
        []
      end

      def parse_nmap_summary(xml)
        finished = xml.to_s[/<finished\b([^>]*)\/?>/, 1].to_s
        hosts = xml.to_s[/<hosts\b([^>]*)\/?>/, 1].to_s
        {
          elapsed_seconds: finished[/elapsed="([^"]+)"/, 1]&.to_f,
          summary: finished[/summary="([^"]+)"/, 1].to_s,
          exit_code: finished[/exit="([^"]+)"/, 1].to_s,
          hosts_up: hosts[/up="(\d+)"/, 1]&.to_i,
          hosts_down: hosts[/down="(\d+)"/, 1]&.to_i,
          total_hosts: hosts[/total="(\d+)"/, 1]&.to_i
        }
      rescue
        {}
      end

      def unavailable(tool, target)
        { available: false, tool: tool, target: target, status: 'error',
          reason: "#{tool} binary bulunamadı", verification: 'none',
          note: 'Gerçek araç kurulu değil; sahte tarama sonucu üretilmez.' }
      end

      def error_result(tool, target, msg)
        { available: false, tool: tool, target: target, status: 'error',
          reason: msg.to_s[0, 200], verification: 'none' }
      end

      def merge_error(base, out, err)
        base.merge(stderr_excerpt: err.to_s[0, 300], stdout_excerpt: out.to_s[0, 300])
      end

      # ShellWords, Ruby stdlib içindedir; require edilmemişse yüklenir.
      require 'shellwords' unless defined?(ShellWords)
    end
  end
end
