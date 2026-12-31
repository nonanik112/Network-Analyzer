# lib/network_analyzer/system_preflight.rb
#
# Salt-okunur "sahaya çıkmadan önce" sistem hazırlık kontrolü.
# Ruby sürümü, gerekli gem'ler, canlı paket yakalama, PDF motoru, yönetici
# yetkisi, paket yöneticileri ve harici araç envanterini GERÇEK durumdan
# raporlar. Ağ çağrısı yapmaz, hiçbir şeyi kurmaz/değiştirmez; eksik olanı
# "hazır" göstermez. Tüm metinler JSON güvenli UTF-8'dir.
require 'json'
require 'time'
require_relative 'executable_finder'

module NetworkAnalyzer
  module SystemPreflight
    WINDOWS = !!(RUBY_PLATFORM =~ /win32|mingw|mswin/)
    MACOS   = !!(RUBY_PLATFORM =~ /darwin/)

    # Dashboard + CLI için gerçek çalışma zamanı bağımlılıkları (Gemfile ile uyumlu).
    REQUIRED_GEMS = %w[
      sinatra sinatra-contrib faye-websocket thin puma rackup
      thor colorize terminal-table net-ssh async drb fiddle sqlite3
    ].freeze
    OPTIONAL_CAPTURE_GEMS = %w[packetfu pcaprub].freeze

    MIN_RUBY = '3.0.0'.freeze

    class << self
      def build
        platform_info = self.platform_info
        gems_info = gem_status
        capture_info = capture_status(platform_info['elevated'])
        pdf_info = pdf_status(platform_info)
        tools_info = external_tools
        checks = build_checks(platform_info, gems_info, capture_info, pdf_info, tools_info)
        next_steps = checks.filter_map { |c| c['fix'] }.uniq
        warnings = checks.select { |c| c['status'] == 'warn' }.map do |c|
          {
            'id' => c['id'],
            'os' => platform_info['os'],
            'label' => c['label'],
            'detail' => c['detail'],
            'fix' => c['fix']
          }
        end

        {
          'status' => 'ok',
          'generated_at' => Time.now.utc.iso8601,
          'ready' => checks.none? { |c| c['status'] == 'missing' },
          'simulated' => false,
          'local_only' => true,
          'platform' => platform_info,
          'gems' => gems_info,
          'capture' => capture_info,
          'pdf' => pdf_info,
          'external_tools' => tools_info,
          'checks' => checks,
          'warnings' => warnings,
          'next_steps' => next_steps
        }
      rescue StandardError => e
        {
          'status' => 'error',
          'simulated' => false,
          'local_only' => true,
          'reason' => 'preflight_failed',
          'message' => utf8(e.message, 200),
          'checks' => [],
          'warnings' => [],
          'next_steps' => []
        }
      end

      def platform_info
        ruby_ok = ruby_version_ok?
        {
          'os' => os_key,
          'label' => os_label,
          'ruby_version' => RUBY_VERSION,
          'ruby_platform' => RUBY_PLATFORM.to_s,
          'ruby_min' => MIN_RUBY,
          'ruby_ok' => ruby_ok,
          'elevated' => elevated?,
          'package_managers' => package_managers,
          'wsl_available' => WINDOWS ? ExecutableFinder.available?('wsl') : false
        }
      end

      def gem_status
        installed = []
        missing = []
        REQUIRED_GEMS.each do |name|
          (gem_installed?(name) ? installed : missing) << name
        end
        optional = OPTIONAL_CAPTURE_GEMS.map do |name|
          { 'name' => name, 'installed' => gem_installed?(name) }
        end
        {
          'required' => REQUIRED_GEMS,
          'installed' => installed,
          'missing' => missing,
          'ok' => missing.empty?,
          'install_command' => 'bundle install',
          'bundler' => bundler_available?,
          'optional' => optional
        }
      end

      def capture_status(elevated)
        tools = {
          'tshark' => ExecutableFinder.verified_path('tshark'),
          'dumpcap' => ExecutableFinder.verified_path('dumpcap'),
          'tcpdump' => ExecutableFinder.verified_path('tcpdump', extra: ['/usr/sbin/tcpdump', '/usr/bin/tcpdump', '/opt/homebrew/sbin/tcpdump']),
          'pktmon' => WINDOWS ? ExecutableFinder.verified_path('pktmon') : nil
        }
        npcap = WINDOWS ? npcap_present? : nil
        os = os_key
        warnings = capture_warnings(os, tools, npcap, elevated)
        backend = if tools['tshark'] && (os != 'windows' || npcap)
                    'tshark'
                  elsif tools['tcpdump']
                    'tcpdump'
                  elsif tools['pktmon'] && elevated
                    'pktmon'
                  end
        ready = !backend.nil?
        base_note = if ready && backend == 'tshark'
                      'tshark bulundu ve canlı yakalama için hazır.'
                    elsif ready && backend == 'tcpdump'
                      'tcpdump bulundu ve canlı yakalama için hazır.'
                    elsif ready
                      'Windows pktmon yönetici yetkisiyle hazır.'
                    else
                      'Canlı paket yakalama hazır değil.'
                    end
        note = ([base_note] + warnings + ['Çevrimdışı PCAP/PCAPNG analizi araçsız çalışır.']).reject(&:empty?).uniq.join(' ')
        install_command = if ready
                            nil
                          elsif os == 'windows' && tools['tshark'] && !npcap
                            'Npcap kurun: https://npcap.com (veya winget install -e --id WiresharkFoundation.Wireshark)'
                          else
                            capture_install_command(os)
                          end
        {
          'status' => ready ? 'available' : 'unavailable',
          'os' => os,
          'backend' => backend,
          'tools' => tools.transform_values { |v| v ? utf8(v, 260) : nil },
          'npcap' => npcap,
          'elevated' => elevated,
          'warnings' => warnings,
          'optional_gems' => OPTIONAL_CAPTURE_GEMS.map { |g| { 'name' => g, 'installed' => gem_installed?(g) } },
          'install_command' => install_command,
          'note' => note
        }
      end

      # İşletim sistemine özel canlı yakalama uyarıları. Her platformda
      # yalnızca o platformun gerçek gereksinimleri (Npcap/tshark, tcpdump,
      # pktmon, yönetici/root) hatırlatılır.
      def capture_warnings(os, tools, npcap, elevated)
        warnings = []
        tshark = tools['tshark']
        tcpdump = tools['tcpdump']
        pktmon = tools['pktmon']
        case os
        when 'windows'
          if tshark && !npcap
            warnings << 'Windows: tshark bulundu ancak Npcap sürücüsü algılanamadı; canlı paket yakalama için Npcap gerekir (https://npcap.com).'
          elsif tshark.nil? && tcpdump.nil?
            warnings << 'Windows: Canlı paket yakalama için Wireshark/tshark + Npcap sürücüsü gerekir. Kurulum: winget install -e --id WiresharkFoundation.Wireshark'
          end
          if pktmon && !elevated
            warnings << 'Windows: pktmon yalnızca yönetici (Administrator) yetkisiyle canlı yakalama yapabilir.'
          elsif (tshark || tcpdump) && !elevated
            warnings << 'Windows: tshark/tcpdump ile canlı yakalama için yönetici (Administrator) yetkisi gerekebilir.'
          end
        when 'macos'
          if tshark.nil? && tcpdump.nil?
            warnings << 'macOS: Canlı paket yakalama için tshark/tcpdump gerekir (brew install --cask wireshark veya sistem tcpdump).'
          elsif !elevated
            warnings << 'macOS: tcpdump/tshark ile canlı yakalama için root/sudo veya BPF izni gerekir.'
          end
        else
          if tshark.nil? && tcpdump.nil?
            warnings << "Linux: Canlı paket yakalama için tshark/tcpdump gerekir. Kurulum: #{capture_install_command('linux')}"
          elsif !elevated
            warnings << 'Linux: tcpdump/tshark ile canlı yakalama için root/sudo veya CAP_NET_RAW/CAP_NET_ADMIN gerekir.'
          end
        end
        warnings
      end

      def pdf_status(platform = nil)
        require_relative 'pdf_exporter'
        st = NetworkAnalyzer::PdfExporter.status
        tool = st[:tool]
        available = st[:status] == 'available'
        {
          'status' => available ? 'available' : 'unavailable',
          'tool' => tool ? tool[:kind].to_s : nil,
          'path' => tool ? utf8(tool[:path], 260) : nil,
          'note' => utf8(st[:note], 300),
          'install_command' => available ? nil : pdf_install_command(platform && platform['os'])
        }
      rescue StandardError => e
        {
          'status' => 'error',
          'tool' => nil,
          'path' => nil,
          'note' => "PDF motoru kontrol edilemedi: #{utf8(e.message, 160)}",
          'install_command' => nil
        }
      end

      def external_tools
        require_relative 'tool_installer'
        installed = []
        missing = []
        ToolInstaller::CATALOG.each do |id, meta|
          bins = Array(meta[:bins]).map(&:to_s)
          (ExecutableFinder.probe(*bins)[:available] ? installed : missing) << id
        end
        {
          'installed' => installed.length,
          'total' => ToolInstaller::CATALOG.length,
          'installed_tools' => installed,
          'missing_count' => missing.length,
          'note' => 'WSL içindeki araçlar bu sayıma dahil değildir; Kurulum sekmesi WSL dahil gerçek durumu ve kurulum komutlarını gösterir.'
        }
      end

      def build_checks(platform, gems, capture, pdf, tools)
        checks = []

        ruby_ok = platform['ruby_ok']
        checks << {
          'id' => 'ruby',
          'label' => 'Ruby çalışma zamanı',
          'status' => ruby_ok ? 'ok' : 'missing',
          'detail' => "Ruby #{platform['ruby_version']} (#{platform['ruby_platform']}) — en az #{platform['ruby_min']} gerekir.",
          'fix' => nil
        }

        missing_gems = gems['missing']
        checks << {
          'id' => 'gems',
          'label' => "Ruby gem bağımlılıkları (#{gems['required'].length})",
          'status' => missing_gems.empty? ? 'ok' : 'missing',
          'detail' => if missing_gems.empty?
                        'Tüm gerekli gem\'ler kurulu.'
                      else
                        "Eksik gem'ler: #{missing_gems.join(', ')}"
                      end,
          'fix' => missing_gems.empty? ? nil : 'bundle install'
        }

        capture_ready = capture['status'] == 'available' && capture['backend']
        checks << {
          'id' => 'capture',
          'label' => 'Canlı paket yakalama (Monitor / Wireshark)',
          'status' => capture_ready ? 'ok' : 'warn',
          'detail' => capture['note'],
          'fix' => capture_ready ? nil : capture['install_command']
        }

        pdf_ready = pdf['status'] == 'available'
        checks << {
          'id' => 'pdf',
          'label' => 'PDF rapor motoru',
          'status' => pdf_ready ? 'ok' : 'warn',
          'detail' => if pdf_ready
                        "Hazır: #{pdf['tool']} (#{pdf['path']})"
                      else
                        pdf['note'].to_s
                      end,
          'fix' => pdf_ready ? nil : pdf['install_command']
        }

        tools_status = if tools['installed'] == tools['total']
                         'ok'
                       elsif tools['installed'].zero?
                         'warn'
                       else
                         'info'
                       end
        checks << {
          'id' => 'tools',
          'label' => "Harici araçlar (#{tools['total']} katalog)",
          'status' => tools_status,
          'detail' => "#{tools['installed']}/#{tools['total']} araç bu makinede kurulu. Eksik araçlar Kurulum sekmesinden gerçek kurulum veya işletim sistemine uygun komutla tamamlanır. #{tools['note']}",
          'fix' => nil
        }

        checks << {
          'id' => 'elevation',
          'label' => 'Yönetici / root yetkisi',
          'status' => 'info',
          'detail' => if platform['elevated']
                        'Yönetici yetkisi mevcut.'
                      else
                        'Yönetici yetkisi yok. Canlı yakalama, pktmon ve choco/apt gibi paket yöneticileri için gerekebilir; gerekli değilse araç normal kullanıcı olarak da çalışır.'
                      end,
          'fix' => nil
        }

        checks
      end

      # ── Yardımcılar ────────────────────────────────────────────────
      def os_key
        return 'windows' if WINDOWS
        return 'macos' if MACOS
        'linux'
      end

      def os_label
        case os_key
        when 'windows' then "Windows (#{RUBY_PLATFORM})"
        when 'macos' then "macOS (#{RUBY_PLATFORM})"
        else
          distro = linux_distro
          "Linux#{distro.empty? ? '' : " — #{distro}"} (#{RUBY_PLATFORM})"
        end
      end

      def linux_distro
        return '' unless File.file?('/etc/os-release')
        txt = File.read('/etc/os-release') rescue ''
        line = txt.lines.find { |l| l.start_with?('PRETTY_NAME=') } || txt.lines.find { |l| l.start_with?('ID=') }
        utf8(line.to_s.sub(/\A[A-Z_]+=/, '').strip.delete('"'), 80)
      rescue StandardError
        ''
      end

      def ruby_version_ok?
        Gem::Version.new(RUBY_VERSION) >= Gem::Version.new(MIN_RUBY)
      rescue StandardError
        false
      end

      def elevated?
        if WINDOWS
          require_relative 'tool_installer'
          ToolInstaller.root?
        else
          Process.uid.zero?
        end
      rescue StandardError
        false
      end

      def package_managers
        names = if WINDOWS
                  %w[winget choco]
                elsif MACOS
                  %w[brew]
                else
                  %w[apt-get dnf pacman zypper apk]
                end
        names.select { |m| ExecutableFinder.available?(m) }
      end

      def gem_installed?(name)
        return true if Gem.loaded_specs.key?(name.to_s)
        !Gem::Specification.find_all_by_name(name.to_s).empty?
      rescue StandardError
        false
      end

      def bundler_available?
        gem_installed?('bundler') || ExecutableFinder.available?('bundle', 'bundle.bat', 'bundle.cmd')
      end

      def npcap_present?
        root = ENV['SystemRoot'].to_s
        root = 'C:/Windows' if root.empty?
        root = root.tr('\\', '/')
        candidates = [
          File.join(root, 'System32', 'Npcap', 'wpcap.dll'),
          File.join(root, 'System32', 'wpcap.dll'),
          'C:/Program Files/Npcap/wpcap.dll'
        ]
        candidates.any? { |p| File.file?(p) }
      rescue StandardError
        false
      end

      def capture_install_command(os = nil)
        os ||= os_key
        pms = package_managers
        case os
        when 'windows'
          'winget install -e --id WiresharkFoundation.Wireshark'
        when 'macos'
          pms.include?('brew') ? 'brew install --cask wireshark' : 'https://www.wireshark.org/download.html'
        else
          if pms.include?('apt-get')
            'sudo apt-get install -y tshark tcpdump'
          elsif pms.include?('dnf')
            'sudo dnf install -y wireshark-cli tcpdump'
          elsif pms.include?('pacman')
            'sudo pacman -S --noconfirm wireshark-cli tcpdump'
          elsif pms.include?('zypper')
            'sudo zypper install -y wireshark-cli tcpdump'
          elsif pms.include?('apk')
            'sudo apk add tshark tcpdump'
          else
            'Dağıtımınızın paket yöneticisiyle tshark veya tcpdump kurun.'
          end
        end
      end

      def pdf_install_command(os = nil)
        os ||= os_key
        pms = package_managers
        case os
        when 'windows'
          pms.include?('choco') ? 'choco install -y wkhtmltopdf' : 'Edge/Chrome kurun veya choco install -y wkhtmltopdf'
        when 'macos'
          pms.include?('brew') ? 'brew install --cask chromium' : 'Google Chrome veya Chromium kurun'
        else
          if pms.include?('apt-get')
            'sudo apt-get install -y chromium || sudo apt-get install -y wkhtmltopdf'
          elsif pms.include?('dnf')
            'sudo dnf install -y chromium || sudo dnf install -y wkhtmltopdf'
          elsif pms.include?('pacman')
            'sudo pacman -S --noconfirm chromium || sudo pacman -S --noconfirm wkhtmltopdf'
          else
            'Headless Chromium/Chrome veya wkhtmltopdf kurun.'
          end
        end
      end

      def utf8(value, limit = 300)
        raw = value.to_s.dup
        s = if raw.encoding == Encoding::UTF_8
              raw.valid_encoding? ? raw : raw.scrub('?')
            elsif raw.encoding == Encoding::ASCII_8BIT
              dup = raw.dup.force_encoding(Encoding::UTF_8)
              dup.valid_encoding? ? dup : dup.scrub('?')
            else
              raw.encode(Encoding::UTF_8, invalid: :replace, undef: :replace, replace: '?')
            end
        s = s.gsub(/[\x00-\x08\x0B\x0C\x0E-\x1F]/, ' ')
        s[0, limit].to_s
      rescue StandardError
        value.to_s.encode(Encoding::UTF_8, invalid: :replace, undef: :replace, replace: '?').scrub('?')[0, limit].to_s
      end
    end
  end
end
