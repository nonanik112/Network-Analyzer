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

module NetworkAnalyzer
  module ExecutableFinder
    WINDOWS = !!(RUBY_PLATFORM =~ /win32|mingw|mswin/)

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
    @cache_mutex = Mutex.new

    class << self
      def clear_cache!
        @cache_mutex.synchronize { @cache = {} }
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

      def available?(*names, extra: [])
        !find(*names, extra: extra).nil?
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
    end
  end
end
