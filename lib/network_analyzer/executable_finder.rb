# lib/network_analyzer/executable_finder.rb
#
# İşletim sisteminden bağımsız gerçek binary bulucu.
# Hiçbir zaman sahte yol üretmez; yalnızca diskte var olan (Unix'te
# çalıştırılabilir) dosyayı döner.
#
# Arama sırası:
#   1) Açıkça verilen adaylar (extra)
#   2) Ortam değişkeni: <TOOL>_PATH ve NETANALYZER_<TOOL>_PATH
#   3) PATH: Windows `where`, Unix `command -v` / `which`
#   4) Windows App Paths kaydı (kurulum PATH'e eklemese bile)
#   5) Bilinen kurulum dizinleri + uygulamaya özel alt dizinler
#
# Windows örneği: Nmap `C:\Program Files (x86)\Nmap\nmap.exe`,
# Wireshark `...\Wireshark\tshark.exe`, YARA `...\YARA\yara64.exe`,
# Edge `...\Microsoft\Edge\Application\msedge.exe`.
require 'rbconfig'
require 'open3'
require 'timeout'

module NetworkAnalyzer
  module ExecutableFinder
    WINDOWS = !!(RUBY_PLATFORM =~ /win32|mingw|mswin/)

    # Doğrulanmış tespit için çalıştırılabilir binary'nin gerçekten başlatılıp
    # anlamlı bir çıktı/çıkış kodu üretmesi gerekir. Yalnızca dosya varlığı
    # veya `where`/`command -v` sonucu yeterli sayılmaz.
    PROBE_TIMEOUT = 5
    PROBE_OUTPUT_LIMIT = 32_768
    PROBE_ATTEMPT_SEPARATOR = "\u0000"
    PROBE_OS_ERROR_PATTERNS = [
      /not recognized as an internal or external command/i,
      /is not compatible with the version of windows/i,
      /access is denied/i,
      /erişim engellendi/i,
      /permission denied/i,
      /no such file or directory/i,
      /exec format error/i,
      /cannot execute binary file/i,
      /bad interpreter/i,
      /command not found/i,
      /shared librar(?:y|ies).*(?:not found|cannot open)/i,
      /the system cannot find the (?:file|path) specified/i
    ].freeze

    # Araca özel probe argümanları. Bazı araçlar --version yerine -version,
    # -V veya alt komut kullanır; bazıları yardım çıktısını sıfır dışı kodla
    # döndürür. Bu durumlarda çıktının gerçekten araca ait olduğunu doğrularız.
    PROBE_SPECS = {
      'nmap' => { attempts: [['--version']] },
      'nuclei' => { attempts: [['-version'], ['--version']] },
      'masscan' => { attempts: [['--version']] },
      'nikto' => { attempts: [['-Version'], ['--version']] },
      'testssl' => { attempts: [['--version']] },
      'testssl.sh' => { attempts: [['--version']] },
      'wpscan' => { attempts: [['--version']] },
      'msfconsole' => { attempts: [['--version']] },
      'msfvenom' => { attempts: [['--version']] },
      'sqlmap' => { attempts: [['--version']] },
      'hydra' => { attempts: [['-h']], allow_nonzero: true, expect: /hydra/i },
      'medusa' => { attempts: [['-h']], allow_nonzero: true, expect: /medusa/i },
      'john' => { attempts: [['--list=build-info'], ['--version'], ['-h']], allow_nonzero: true },
      'hashcat' => { attempts: [['--version']] },
      'hping3' => { attempts: [['--version']] },
      'slowhttptest' => { attempts: [['-h']], allow_nonzero: true, expect: /slowhttptest|usage/i },
      'responder' => { attempts: [['-h']], allow_nonzero: true, expect: /responder|usage/i },
      'responder.py' => { attempts: [['-h']], allow_nonzero: true, expect: /responder|usage/i },
      'bloodhound' => { attempts: [['--version']] },
      'bloodhound-python' => { attempts: [['--version']] },
      'crackmapexec' => { attempts: [['--version']] },
      'cme' => { attempts: [['--version']] },
      'nxc' => { attempts: [['--version']] },
      'impacket-smbserver' => { attempts: [['-h']], allow_nonzero: true, expect: /usage|impacket/i },
      'impacket-psexec' => { attempts: [['-h']], allow_nonzero: true, expect: /usage|impacket/i },
      'gobuster' => { attempts: [['version'], ['--version']] },
      'ffuf' => { attempts: [['-V'], ['--version']] },
      'dirb' => { attempts: [['-h']], allow_nonzero: true, expect: /dirb|usage/i },
      'wfuzz' => { attempts: [['--version'], ['--help']], allow_nonzero: true },
      'chisel' => { attempts: [['version'], ['--version']] },
      'ligolo-ng' => { attempts: [['--version'], ['version']] },
      'proxychains4' => { attempts: [['--version'], ['-V'], ['-h']], allow_nonzero: true, expect: /proxychains|usage/i },
      'proxychains' => { attempts: [['--version'], ['-V'], ['-h']], allow_nonzero: true, expect: /proxychains|usage/i },
      'theharvester' => { attempts: [['--version']] },
      'amass' => { attempts: [['-version'], ['--version']] },
      'subfinder' => { attempts: [['-version'], ['--version']] },
      'lynis' => { attempts: [['--version']] },
      'rkhunter' => { attempts: [['--version']] },
      'chkrootkit' => { attempts: [['-V'], ['-v']], allow_nonzero: true, expect: /chkrootkit/i },
      'searchsploit' => { attempts: [['--version']] },
      'tshark' => { attempts: [['--version']] },
      'wireshark' => { attempts: [['--version']] },
      'dumpcap' => { attempts: [['--version']] },
      'capinfos' => { attempts: [['--version']] },
      'editcap' => { attempts: [['--version']] },
      'tcpdump' => { attempts: [['--version']] },
      'yara' => { attempts: [['--version']] },
      'yara64' => { attempts: [['--version']] },
      'wkhtmltopdf' => { attempts: [['--version']] },
      'msedge' => { attempts: [['--version']] },
      'chrome' => { attempts: [['--version']] },
      'chromium' => { attempts: [['--version']] },
      'google-chrome' => { attempts: [['--version']] },
      'google-chrome-stable' => { attempts: [['--version']] },
      'brave' => { attempts: [['--version']] },
      'vivaldi' => { attempts: [['--version']] },
      'node' => { attempts: [['--version']] },
      'npx' => { attempts: [['--version']], allow_nonzero: true },
      'npm' => { attempts: [['--version']] },
      'docker' => { attempts: [['--version']] },
      'git' => { attempts: [['--version']] },
      'ruby' => { attempts: [['--version']] },
      'bundle' => { attempts: [['--version']] },
      'bundler' => { attempts: [['--version']] },
      'gem' => { attempts: [['--version']] },
      'wsl' => { attempts: [['--version'], ['--status'], ['--help']], allow_nonzero: true },
      'winget' => { attempts: [['--version']] },
      'choco' => { attempts: [['--version']] },
      'scoop' => { attempts: [['--version']] },
      'brew' => { attempts: [['--version']] },
      'apt-get' => { attempts: [['--version']] },
      'dnf' => { attempts: [['--version']] },
      'pacman' => { attempts: [['--version']] },
      'zypper' => { attempts: [['--version']] },
      'apk' => { attempts: [['--version']] },
      'ip' => { attempts: [['-V'], ['--version']] },
      'ifconfig' => { attempts: [['--version']], allow_nonzero: true, expect: /ifconfig|usage/i },
      'netsh' => { attempts: [['/?'], []], allow_nonzero: true, expect: /netsh|usage/i },
      'nmcli' => { attempts: [['--version']] },
      'airport' => { attempts: [[]], allow_nonzero: true, expect: /airport|usage/i },
      'pktmon' => { attempts: [['/?'], ['help']] },
      'nginx' => { attempts: [['-v']] },
      'caddy' => { attempts: [['version']] },
      'haproxy' => { attempts: [['-v']] },
      'mitmproxy' => { attempts: [['--version']] },
      'socat' => { attempts: [['-V']] },
      'traefik' => { attempts: [['version']] },
      'sqlite3' => { attempts: [['--version']] }
    }.freeze

    DEFAULT_PROBE_SPEC = {
      attempts: [['--version'], ['-version'], ['-V'], ['version']]
    }.freeze

    # Uygulamaya özel kurulum yolları (kök dizine göre).
    APP_SUBPATHS = {
      'nmap'        => [%w[Nmap nmap.exe], %w[Nmap nmap]],
      'tshark'      => [%w[Wireshark tshark.exe], %w[Wireshark tshark]],
      'dumpcap'     => [%w[Wireshark dumpcap.exe]],
      'capinfos'    => [%w[Wireshark capinfos.exe]],
      'editcap'     => [%w[Wireshark editcap.exe]],
      'yara'        => [%w[YARA yara64.exe], %w[YARA yara.exe]],
      'yara64'      => [%w[YARA yara64.exe]],
      'msedge'      => [%w[Microsoft Edge Application msedge.exe]],
      'chrome'      => [%w[Google Chrome Application chrome.exe]],
      'chromium'    => [%w[Chromium Application chrome.exe]],
      'brave'       => [%w[BraveSoftware Brave-Browser Application brave.exe]],
      'vivaldi'     => [%w[Vivaldi Application vivaldi.exe]],
      'node'        => [%w[nodejs node.exe]],
      'npm'         => [%w[nodejs npm.cmd]],
      'git'         => [%w[Git cmd git.exe], %w[Git bin git.exe]],
      'wkhtmltopdf' => [%w[wkhtmltopdf bin wkhtmltopdf.exe]],
      'winget'      => [%w[Microsoft WindowsApps winget.exe]]
    }.freeze

    # Yalnızca bu adlar için kayıt defteri App Paths sorgusu yapılır
    # (her araç için reg.exe çağırmak gereksiz yavaşlık yaratır).
    REGISTRY_BASES = %w[
      nmap tshark wireshark yara yara64 msedge chrome chromium brave vivaldi
      node npm git wkhtmltopdf winget
    ].freeze

    UNIX_DIRS = %w[
      /usr/local/bin /usr/bin /bin
      /usr/local/sbin /usr/sbin /sbin
      /opt/homebrew/bin /opt/homebrew/sbin
      /opt/local/bin /snap/bin /opt/nmap/bin
      /Applications/Wireshark.app/Contents/MacOS
    ].freeze

    CACHE_TTL = 10 # saniye; kurulumdan sonra clear_cache! ile temizlenir
    @cache = {}
    @probe_cache = {}
    @cache_mutex = Mutex.new

    class << self
      def clear_cache!
        @cache_mutex.synchronize do
          @cache = {}
          @probe_cache = {}
        end
      end

      # Birden çok ad denenebilir: find('yara64', 'yara')
      def find(*names, extra: [], fresh: false)
        flat = names.flatten.compact.map(&:to_s)
        sig = flat.map do |n|
          b = n.sub(/\.(exe|sh|bat|cmd|com)\z/i, '').upcase.gsub(/[^A-Z0-9]/, '_')
          [ENV["#{b}_PATH"], ENV["NETANALYZER_#{b}_PATH"]]
        end
        key = [flat, Array(extra).map(&:to_s), sig]
        unless fresh
          hit = @cache_mutex.synchronize { @cache[key] }
          return hit[:path] if hit && (Time.now - hit[:at]) < CACHE_TTL
        end
        result = nil
        flat.each do |name|
          path_candidates(name, extra: extra).each do |candidate|
            resolved = resolve(candidate)
            if resolved
              result = resolved
              break
            end
          end
          break if result
        end
        @cache_mutex.synchronize { @cache[key] = { path: result, at: Time.now } }
        result
      rescue StandardError
        nil
      end

      def find!(name, extra: [])
        find(name, extra: extra)
      end

      # Doğrulanmış kullanılabilirlik: yalnızca dosya yolunu bulmakla kalmaz,
      # binary'yi doğrudan (shell string olmadan) çalıştırıp sürüm/yardım
      # probe'undan anlamlı sonuç almayı şart koşar.
      def available?(*names, extra: [], args: nil, timeout: PROBE_TIMEOUT, fresh: false)
        probe(*names, extra: extra, args: args, timeout: timeout, fresh: fresh)[:available] == true
      end

      def verified_path(*names, extra: [], args: nil, timeout: PROBE_TIMEOUT, fresh: false)
        info = probe(*names, extra: extra, args: args, timeout: timeout, fresh: fresh)
        info[:available] ? info[:path] : nil
      end

      def probe(*names, extra: [], args: nil, timeout: PROBE_TIMEOUT, fresh: false, env: nil)
        flat = names.flatten.compact.map(&:to_s)
        return probe_failure(name: flat.first, reason: 'not_found') if flat.empty?

        extra_list = Array(extra).map(&:to_s)
        args_key = args.nil? ? nil : Array(args).map { |a| a.is_a?(Array) ? a.map(&:to_s) : a.to_s }
        env_key = env.nil? ? nil : env.map { |k, v| [k.to_s, v.nil? ? nil : v.to_s] }.sort_by(&:first)
        key = [:probe, flat, extra_list, args_key, env_key, environment_signature(flat)]
        unless fresh
          hit = @cache_mutex.synchronize { @probe_cache[key] }
          return hit[:result].dup if hit && (Time.now - hit[:at]) < CACHE_TTL
        end

        result = probe_uncached(flat, extra: extra_list, args: args, timeout: timeout, env: env, fresh: fresh)
        @cache_mutex.synchronize { @probe_cache[key] = { result: result, at: Time.now } }
        result.dup
      rescue StandardError => e
        probe_failure(name: names.to_s, reason: "probe_error: #{e.class}: #{e.message.to_s[0, 120]}")
      end

      # Belirli bir dosya yolunu (PATH araması yapmadan) doğrular.
      def probe_path(path, args: nil, timeout: PROBE_TIMEOUT, fresh: false, env: nil)
        raw_path = path.to_s.strip
        return probe_failure(reason: 'not_found') if raw_path.empty?
        resolved = resolve(raw_path)
        env_key = env.nil? ? nil : env.map { |k, v| [k.to_s, v.nil? ? nil : v.to_s] }.sort_by(&:first)
        key = [:probe_path, raw_path, resolved, args.nil? ? nil : Array(args).map(&:to_s), env_key]
        unless fresh
          hit = @cache_mutex.synchronize { @probe_cache[key] }
          return hit[:result].dup if hit && (Time.now - hit[:at]) < CACHE_TTL
        end
        return probe_failure(reason: 'not_found', rejected_path: raw_path) unless resolved

        spec = probe_spec_for(resolved, override_args: args)
        outcome = try_probe_path(resolved, spec, timeout: timeout, env: env)
        result = if outcome[:success]
                   outcome[:success].merge(name: File.basename(resolved))
                 else
                   detail = outcome[:diagnostics].first || { reason: 'probe_failed' }
                   probe_failure(name: File.basename(resolved), reason: detail[:reason],
                                 rejected_path: resolved, diagnostics: outcome[:diagnostics],
                                 args: detail[:args], output_excerpt: detail[:output_excerpt])
                 end
        @cache_mutex.synchronize { @probe_cache[key] = { result: result, at: Time.now } }
        result.dup
      end

      # WSL içinde aynı doğrulama mantığını kullanabilmek için probe planı.
      def probe_plan_for(name)
        spec = probe_spec_for(name)
        { attempts: spec[:attempts], allow_nonzero: spec[:allow_nonzero] == true }
      end

      def path_candidates(name, extra: [])
        base = name.sub(/\.(exe|sh|bat|cmd|com)\z/i, '')
        env_key = base.upcase.gsub(/[^A-Z0-9]/, '_')
        list = []
        Array(extra).each { |p| list << p }
        list << ENV["#{env_key}_PATH"]
        list << ENV["NETANALYZER_#{env_key}_PATH"]

        # PATH dizinlerini doğrudan Ruby ile tara (alt süreç yok, hızlı ve
        # işletim sisteminden bağımsız). Windows'ta PATHEXT uzantıları eklenir.
        ENV['PATH'].to_s.split(File::PATH_SEPARATOR).each do |dir|
          dir = dir.to_s.strip.delete('"')
          next if dir.empty?
          if WINDOWS
            if name.match?(/\.(exe|bat|cmd|com)\z/i)
              list << File.join(dir, name)
            else
              %w[.exe .bat .cmd .com].each { |ext| list << File.join(dir, "#{name}#{ext}") }
              list << File.join(dir, name)
            end
          else
            list << File.join(dir, name)
          end
        end

        if WINDOWS
          list.concat(registry_candidates(base)) if REGISTRY_BASES.include?(base)
          list.concat(windows_dirs(base, name))
        else
          list.concat(unix_dirs(base, name))
        end

        list.map { |p| p.to_s.strip }.reject(&:empty?).uniq
      end

      # Gerçekten var olan yolu döner. Windows'ta uzantısız ad için
      # .exe/.bat/.cmd/.com da denenir.
      def resolve(path)
        expanded = File.expand_path(path.to_s.strip)
        if WINDOWS
          # Windows App Execution Alias'ları (örn. winget.exe) reparse point
          # olduğundan File.file? false dönebilir; .exe uzantılı ve mevcut
          # dosyayı kabul et.
          return expanded if File.file?(expanded) || (expanded.match?(/\.(exe|com)\z/i) && File.exist?(expanded))
          %w[.exe .bat .cmd .com].each do |ext|
            candidate = expanded + ext
            return candidate if File.file?(candidate) || (ext == '.exe' && File.exist?(candidate))
          end
          nil
        elsif File.file?(expanded) && File.executable?(expanded)
          expanded
        end
      rescue StandardError
        nil
      end

      # Windows kurulumları PATH'i güncellemese bile yolu App Paths'a yazar.
      def registry_candidates(base)
        exe = "#{base}.exe"
        keys = [
          %Q{"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\App Paths\\#{exe}"},
          %Q{"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\App Paths\\#{exe}"},
          %Q{"HKLM\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\App Paths\\#{exe}"}
        ]
        keys.flat_map do |key|
          `reg query #{key} /ve 2>NUL`.to_s.lines.filter_map do |line|
            parts = line.split(/\s{2,}/)
            next unless parts.size >= 3 && parts[1].to_s.match?(/REG_(SZ|EXPAND_SZ)/i)
            value = parts[2].to_s.strip
                        .gsub(/%ProgramFiles\(x86\)%/i, ENV['ProgramFiles(x86)'].to_s)
                        .gsub(/%ProgramFiles%/i, ENV['ProgramFiles'].to_s)
                        .gsub(/%LOCALAPPDATA%/i, ENV['LOCALAPPDATA'].to_s)
            value.empty? ? nil : value
          end
        end
      rescue StandardError
        []
      end

      def windows_dirs(base, name)
        roots = [
          ENV['ProgramFiles(x86)'], ENV['ProgramFiles'], ENV['ProgramW6432'],
          (File.join(ENV['LOCALAPPDATA'], 'Programs') if ENV['LOCALAPPDATA']),
          ENV['LOCALAPPDATA'],
          (File.join(ENV['LOCALAPPDATA'], 'Microsoft', 'WindowsApps') if ENV['LOCALAPPDATA']),
          (File.join(ENV['USERPROFILE'], 'scoop', 'shims') if ENV['USERPROFILE']),
          'C:\ProgramData\chocolatey\bin',
          'C:\ProgramData\scoop\shims',
          (File.join(ENV['SystemRoot'] || 'C:\Windows', 'System32'))
        ].compact.reject(&:empty?)

        # winget "portable" paketleri (örn. YARA) kendi paket dizinine kurulur
        # ve PATH'i yalnızca yeni süreçler görür. Çalışan sunucu PATH'i
        # güncellenmeden de bulabilmek için WinGet dizinlerini tara.
        if ENV['LOCALAPPDATA']
          winget_root = File.join(ENV['LOCALAPPDATA'], 'Microsoft', 'WinGet')
          links = File.join(winget_root, 'Links')
          roots << links if File.directory?(links)
          pkgs = File.join(winget_root, 'Packages')
          if File.directory?(pkgs)
            (Dir.children(pkgs) rescue []).each do |entry|
              pkg = File.join(pkgs, entry)
              next unless File.directory?(pkg)
              roots << pkg
              (Dir.children(pkg) rescue []).each do |subname|
                sub = File.join(pkg, subname)
                next unless File.directory?(sub)
                roots << sub
                bin = File.join(sub, 'bin')
                roots << bin if File.directory?(bin)
              end
            end
          end
        end
        # scoop uygulama dizinleri
        if ENV['USERPROFILE']
          scoop_apps = File.join(ENV['USERPROFILE'], 'scoop', 'apps')
          if File.directory?(scoop_apps)
            (Dir.children(scoop_apps) rescue []).each do |app_name|
              app_cur = File.join(scoop_apps, app_name, 'current')
              next unless File.directory?(app_cur)
              roots << app_cur
              bin = File.join(app_cur, 'bin')
              roots << bin if File.directory?(bin)
            end
          end
        end

        list = roots.flat_map do |root|
          [
            File.join(root, name), File.join(root, "#{base}.exe"),
            File.join(root, base, name), File.join(root, base, "#{base}.exe"),
            File.join(root, base, 'bin', "#{base}.exe"),
            File.join(root, base, 'bin', name)
          ]
        end

        subpaths = APP_SUBPATHS[base] || APP_SUBPATHS[name]
        Array(subpaths).each do |parts|
          roots.each { |root| list << File.join(root, *parts) }
        end
        list
      end

      def unix_dirs(base, name)
        dirs = UNIX_DIRS.dup
        # Homebrew Cellar ve Linuxbrew gibi sürümlü kurulumlar
        dirs.concat(Dir.glob('/opt/homebrew/opt/*/bin'))
        dirs.concat(Dir.glob('/usr/local/opt/*/bin'))
        dirs.concat(Dir.glob(File.join(Dir.home, '.local', 'bin'))) if Dir.home
        dirs.flat_map { |dir| [File.join(dir, name), File.join(dir, base)] }.uniq
      rescue StandardError
        UNIX_DIRS.flat_map { |dir| [File.join(dir, name), File.join(dir, base)] }
      end

      private

      def environment_signature(flat)
        keys = flat.flat_map do |name|
          base = name.sub(/\.(exe|sh|bat|cmd|com)\z/i, '')
          key = base.upcase.gsub(/[^A-Z0-9]/, '_')
          [ENV["#{key}_PATH"], ENV["NETANALYZER_#{key}_PATH"]]
        end
        [ENV['PATH'].to_s, *keys]
      end

      def probe_failure(name: nil, reason: 'probe_failed', rejected_path: nil,
                        diagnostics: [], args: nil, output_excerpt: nil)
        {
          available: false,
          path: nil,
          version: nil,
          version_line: nil,
          verified: false,
          method: 'direct_exec',
          reason: reason.to_s,
          probe_args: args,
          rejected_path: rejected_path,
          output_excerpt: output_excerpt,
          diagnostics: Array(diagnostics),
          name: name
        }
      end

      def probe_uncached(flat, extra:, args:, timeout:, env:, fresh: false)
        diagnostics = []
        rejected_path = nil
        any_candidate = false
        seen = {}
        flat.each do |name|
          path_candidates(name, extra: extra).each do |candidate|
            resolved = resolve(candidate)
            next unless resolved
            seen_key = WINDOWS ? resolved.downcase : resolved
            next if seen[seen_key]
            seen[seen_key] = true
            any_candidate = true
            spec = probe_spec_for(resolved, override_args: args)
            outcome = try_probe_path(resolved, spec, timeout: timeout, env: env)
            if outcome[:success]
              return outcome[:success].merge(name: name)
            end
            rejected_path ||= resolved
            Array(outcome[:diagnostics]).each do |diag|
              diagnostics << diag.merge(path: resolved) if diagnostics.length < 24
            end
          end
        end

        if any_candidate
          first = diagnostics.first || {}
          reason = first[:reason] || 'probe_failed'
          probe_failure(name: flat.first, reason: reason, rejected_path: rejected_path,
                        diagnostics: diagnostics, args: first[:args],
                        output_excerpt: first[:output_excerpt])
        else
          probe_failure(name: flat.first, reason: 'not_found')
        end
      end

      def probe_spec_for(name_or_path, override_args: nil)
        leaf = File.basename(name_or_path.to_s.tr('\\', '/')).downcase
        keys = [leaf, leaf.sub(/\.(exe|cmd|bat|com)\z/, ''), leaf.sub(/\.sh\z/, '')]
        spec = keys.filter_map { |k| PROBE_SPECS[k] }.first || DEFAULT_PROBE_SPEC
        unless override_args.nil?
          return {
            attempts: [Array(override_args).map(&:to_s)],
            allow_nonzero: false,
            expect: nil
          }
        end
        spec
      end

      def try_probe_path(path, spec, timeout:, env:)
        attempts = Array(spec[:attempts])
        attempts = [['--version']] if attempts.empty?
        diagnostics = []
        tried = {}
        attempts.each do |attempt_args|
          arg_list = Array(attempt_args).map(&:to_s)
          next if tried[arg_list]
          tried[arg_list] = true
          run = run_probe_process(path, arg_list, timeout: timeout, env: env)
          text = decode_probe_output([run[:stdout], run[:stderr]].compact.join("\n")).strip
          excerpt = text[0, 400]
          exit_code = run[:exit_code]

          if run[:spawn_error]
            diagnostics << { args: arg_list, reason: "spawn_failed: #{run[:spawn_error]}",
                             exit_code: exit_code, output_excerpt: excerpt }
            next
          end
          if run[:timed_out]
            diagnostics << { args: arg_list, reason: 'timeout', exit_code: exit_code,
                             output_excerpt: excerpt }
            next
          end
          if text.empty?
            diagnostics << { args: arg_list, reason: 'empty_output', exit_code: exit_code,
                             output_excerpt: excerpt }
            next
          end
          if PROBE_OS_ERROR_PATTERNS.any? { |re| text.match?(re) }
            diagnostics << { args: arg_list, reason: 'os_error_output', exit_code: exit_code,
                             output_excerpt: excerpt }
            next
          end
          if exit_code != 0 && !spec[:allow_nonzero]
            diagnostics << { args: arg_list, reason: "nonzero_exit_#{exit_code}",
                             exit_code: exit_code, output_excerpt: excerpt }
            next
          end
          if spec[:expect] && !text.match?(spec[:expect])
            diagnostics << { args: arg_list, reason: 'expectation_mismatch', exit_code: exit_code,
                             output_excerpt: excerpt }
            next
          end

          lines = text.lines.map(&:strip).reject(&:empty?)
          version_line = lines.first.to_s[0, 200]
          version = extract_probe_version(text) || version_line[0, 160]
          return {
            success: {
              available: true,
              path: path,
              version: version,
              version_line: version_line,
              verified: true,
              method: 'direct_exec',
              reason: nil,
              probe_args: arg_list,
              exit_code: exit_code,
              output_excerpt: excerpt
            }
          }
        end
        { success: nil, diagnostics: diagnostics }
      end

      def run_probe_process(path, argv, timeout:, env: nil)
        spawn_env = (env || {}).transform_keys(&:to_s)
        spawn_opts = WINDOWS ? {} : { pgroup: true }
        stdin = stdout = stderr = wait_thr = nil
        out = ''.b
        err = ''.b
        t_out = t_err = nil
        timed_out = false
        begin
          stdin, stdout, stderr, wait_thr = Open3.popen3(spawn_env, path.to_s, *argv, **spawn_opts)
          stdin.close rescue nil
          t_out = Thread.new { read_pipe_limited(stdout, out) }
          t_err = Thread.new { read_pipe_limited(stderr, err) }
          begin
            Timeout.timeout(timeout.to_f) { wait_thr.value }
          rescue Timeout::Error
            timed_out = true
            kill_probe_tree(wait_thr.pid)
          end
          [t_out, t_err].each { |t| t.join(1.0) }
          unless wait_thr.join(1.0)
            kill_probe_tree(wait_thr.pid)
            wait_thr.join(2.0)
          end
          exit_code = begin
            wait_thr.value.exitstatus
          rescue StandardError
            nil
          end
          {
            stdout: out, stderr: err, exit_code: exit_code,
            timed_out: timed_out, spawn_error: nil
          }
        rescue Errno::ENOENT, Errno::EACCES, Errno::EINVAL, Errno::ENOEXEC, SystemCallError => e
          {
            stdout: out, stderr: err, exit_code: nil,
            timed_out: timed_out, spawn_error: "#{e.class}: #{e.message.to_s[0, 160]}"
          }
        ensure
          [t_out, t_err].each do |t|
            next unless t
            t.kill if t.alive? rescue nil
          end
          [stdin, stdout, stderr].each do |io|
            begin
              io.close if io && !io.closed?
            rescue StandardError
              nil
            end
          end
        end
      end

      def read_pipe_limited(io, buffer)
        loop do
          chunk = io.readpartial(4096)
          next if chunk.nil?
          if buffer.bytesize < PROBE_OUTPUT_LIMIT
            remain = PROBE_OUTPUT_LIMIT - buffer.bytesize
            buffer << chunk.b.byteslice(0, remain)
          end
        end
      rescue EOFError, IOError, Errno::EINVAL, Errno::EBADF
        nil
      end

      def kill_probe_tree(pid)
        pid = pid.to_i
        return if pid <= 0
        if WINDOWS
          system('taskkill', '/PID', pid.to_s, '/T', '/F', out: File::NULL, err: File::NULL)
        else
          begin
            Process.kill('TERM', -pid)
          rescue StandardError
            begin
              Process.kill('TERM', pid)
            rescue StandardError
              nil
            end
          end
          sleep 0.15
          begin
            Process.kill('KILL', -pid)
          rescue StandardError
            begin
              Process.kill('KILL', pid)
            rescue StandardError
              nil
            end
          end
        end
      rescue StandardError
        nil
      end

      def decode_probe_output(raw)
        text = raw.to_s.dup
        if text.include?("\u0000")
          text.force_encoding('UTF-16LE')
          text = text.encode('UTF-8', invalid: :replace, undef: :replace, replace: '?')
        else
          text.force_encoding('UTF-8')
          text = text.scrub('?')
        end
        text.delete("\u0000").gsub(/[\u0001-\u0008\u000b\u000c\u000e-\u001f]/, '')
      rescue StandardError
        raw.to_s.dup.force_encoding('UTF-8').scrub('?').delete("\u0000")
      end

      def extract_probe_version(text)
        clean = decode_probe_output(text)
        match = clean.match(/(?:\bversion\s+|\bv)?(\d+\.\d+(?:\.\d+)*(?:[-+._][0-9A-Za-z]+)*)/i)
        match && match[1]
      end
    end
  end
end
