# lib/network_analyzer/tool_installer.rb
#
# İşletim sistemine göre gerçek araç kurulum planı/komutu üretir ve
# mümkün olduğunda kurulumu çalıştırıp sonucu gerçek binary taramasıyla
# doğrular. Hiçbir zaman sahte "kuruldu" sonucu döndürmez.
#
# Davranış:
#   - Zaten kuruluysa: status=already_installed (doğrulanmış yol ile)
#   - Kurulum çalıştırılabilir ve başarılıysa: status=completed + yeniden tarama
#   - Ortam uygun değilse (WSL yok/bozuk, yönetici/sudo gerekli, paket yok):
#     status=manual + mevcut işletim sistemine uygun doğru komut(lar)
#   - Komut çalışıp araç yine bulunamazsa: status=failed/verification_failed
require 'open3'
require 'shellwords'
require_relative 'executable_finder'

module NetworkAnalyzer
  module ToolInstaller
    WINDOWS = !!(RUBY_PLATFORM =~ /win32|mingw|mswin/)

    # group/label/bins: tespit ve UI bilgisi
    # winget/choco: Windows yerel paket kimlikleri
    # apt/dnf/pacman/zypper/apk: Linux dağıtım paket adları
    # brew (+brew_cask): macOS Homebrew
    # fallback: paket deposunda olmayan araçlar için platforma özel komutlar
    CATALOG = {
      'nmap' => {
        group: 'Keşif', label: 'Nmap', bins: %w[nmap],
        winget: 'Insecure.Nmap', choco: 'nmap',
        apt: 'nmap', dnf: 'nmap', pacman: 'nmap', zypper: 'nmap', apk: 'nmap', brew: 'nmap'
      },
      'masscan' => {
        group: 'Keşif', label: 'Masscan', bins: %w[masscan],
        apt: 'masscan', dnf: 'masscan', pacman: 'masscan', zypper: 'masscan', apk: 'masscan', brew: 'masscan'
      },
      'nikto' => {
        group: 'Zafiyet Tarama', label: 'Nikto', bins: %w[nikto],
        apt: 'nikto', dnf: 'nikto', pacman: 'nikto', brew: 'nikto'
      },
      'wpscan' => {
        group: 'Zafiyet Tarama', label: 'WPScan', bins: %w[wpscan],
        fallback: {
          linux: 'sudo gem install wpscan', macos: 'gem install wpscan',
          wsl: 'sudo gem install wpscan'
        },
        note: 'Ruby gem paketi ile kurulur (ruby ve derleme araçları gerekir).'
      },
      'nuclei' => {
        group: 'Zafiyet Tarama', label: 'Nuclei', bins: %w[nuclei],
        brew: 'nuclei',
        fallback: {
          linux: 'go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest',
          macos: 'go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest',
          wsl: 'go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest'
        },
        note: 'Go kurulu olmalı; kurulum sonrası ~/go/bin yolunun PATH\'de olduğundan emin olun.'
      },
      'msfconsole' => {
        group: 'Exploitation', label: 'Metasploit (msfconsole)', bins: %w[msfconsole msfvenom],
        fallback: {
          linux: 'curl -fsSL https://raw.githubusercontent.com/rapid7/metasploit-omnibus/master/config/templates/metasploit-framework-wrappers/msfupdate.erb -o /tmp/msfinstall && chmod +x /tmp/msfinstall && /tmp/msfinstall',
          macos: 'curl -fsSL https://raw.githubusercontent.com/rapid7/metasploit-omnibus/master/config/templates/metasploit-framework-wrappers/msfupdate.erb -o /tmp/msfinstall && chmod +x /tmp/msfinstall && /tmp/msfinstall',
          wsl: 'curl -fsSL https://raw.githubusercontent.com/rapid7/metasploit-omnibus/master/config/templates/metasploit-framework-wrappers/msfupdate.erb -o /tmp/msfinstall && chmod +x /tmp/msfinstall && /tmp/msfinstall'
        },
        note: 'Rapid7 resmi omnibus kurulum betiği.'
      },
      'sqlmap' => {
        group: 'Exploitation', label: 'sqlmap', bins: %w[sqlmap],
        apt: 'sqlmap', dnf: 'sqlmap', pacman: 'sqlmap', brew: 'sqlmap'
      },
      'hydra' => {
        group: 'Parola Saldırıları', label: 'THC-Hydra', bins: %w[hydra],
        apt: 'hydra', dnf: 'hydra', pacman: 'hydra', zypper: 'hydra', brew: 'hydra'
      },
      'medusa' => {
        group: 'Parola Saldırıları', label: 'Medusa', bins: %w[medusa],
        apt: 'medusa', dnf: 'medusa', pacman: 'medusa', brew: 'medusa'
      },
      'john' => {
        group: 'Parola Saldırıları', label: 'John the Ripper', bins: %w[john],
        apt: 'john', dnf: 'john', pacman: 'john', brew: 'john-jumbo'
      },
      'hashcat' => {
        group: 'Parola Saldırıları', label: 'Hashcat', bins: %w[hashcat],
        apt: 'hashcat', dnf: 'hashcat', pacman: 'hashcat', zypper: 'hashcat', brew: 'hashcat'
      },
      'hping3' => {
        group: 'Ağ Saldırıları', label: 'hping3', bins: %w[hping3],
        apt: 'hping3', dnf: 'hping', pacman: 'hping', brew: 'hping'
      },
      'slowhttptest' => {
        group: 'Ağ Saldırıları', label: 'slowhttptest', bins: %w[slowhttptest],
        apt: 'slowhttptest', dnf: 'slowhttptest', pacman: 'slowhttptest', brew: 'slowhttptest'
      },
      'responder' => {
        group: 'Ağ Saldırıları', label: 'Responder', bins: %w[Responder.py responder],
        fallback: {
          linux: 'sudo git clone https://github.com/lgandx/Responder.git /opt/Responder && sudo ln -sf /opt/Responder/Responder.py /usr/local/bin/responder && sudo chmod +x /opt/Responder/Responder.py',
          macos: 'git clone https://github.com/lgandx/Responder.git ~/Responder && chmod +x ~/Responder/Responder.py',
          wsl: 'sudo git clone https://github.com/lgandx/Responder.git /opt/Responder && sudo ln -sf /opt/Responder/Responder.py /usr/local/bin/responder && sudo chmod +x /opt/Responder/Responder.py'
        },
        note: 'GitHub deposundan kurulur; Python 3 gerekir.'
      },
      'bloodhound' => {
        group: 'Post-Exploitation', label: 'BloodHound', bins: %w[bloodhound bloodhound-python],
        apt: 'bloodhound', dnf: 'bloodhound', brew: 'bloodhound', brew_cask: true,
        note: 'BloodHound paketi Debian/Kali depolarında ve macOS Homebrew cask olarak bulunur; diğer dağıtımlarda GitHub Releases kullanılır.'
      },
      'crackmapexec' => {
        group: 'Post-Exploitation', label: 'CrackMapExec', bins: %w[crackmapexec cme nxc],
        fallback: {
          linux: 'pipx install crackmapexec', macos: 'pipx install crackmapexec',
          wsl: 'pipx install crackmapexec'
        },
        note: 'pipx gerekir. Yeni adı NetExec: pipx install netexec'
      },
      'impacket' => {
        group: 'Post-Exploitation', label: 'Impacket', bins: %w[impacket-smbserver impacket-psexec],
        apt: 'python3-impacket', dnf: 'python3-impacket',
        fallback: {
          linux: 'pipx install impacket', macos: 'pipx install impacket',
          wsl: 'pipx install impacket'
        }
      },
      'gobuster' => {
        group: 'Web Tarayıcı', label: 'Gobuster', bins: %w[gobuster],
        apt: 'gobuster', dnf: 'gobuster', pacman: 'gobuster', brew: 'gobuster'
      },
      'ffuf' => {
        group: 'Web Tarayıcı', label: 'ffuf', bins: %w[ffuf],
        winget: 'ffuf.ffuf',
        apt: 'ffuf', dnf: 'ffuf', pacman: 'ffuf', brew: 'ffuf'
      },
      'dirb' => {
        group: 'Web Tarayıcı', label: 'Dirb', bins: %w[dirb],
        apt: 'dirb', dnf: 'dirb', pacman: 'dirb',
        note: 'macOS\'ta Homebrew formülü yoktur; alternatif olarak brew install ffuf veya brew install gobuster kullanın ya da Debian/Kali/WSL tercih edin.'
      },
      'wfuzz' => {
        group: 'Web Tarayıcı', label: 'Wfuzz', bins: %w[wfuzz],
        apt: 'wfuzz', dnf: 'wfuzz', pacman: 'wfuzz', brew: 'wfuzz'
      },
      'chisel' => {
        group: 'Tünel / Proxy', label: 'Chisel', bins: %w[chisel],
        brew: 'chisel',
        fallback: {
          linux: 'go install github.com/jpillora/chisel@latest',
          macos: 'go install github.com/jpillora/chisel@latest',
          wsl: 'go install github.com/jpillora/chisel@latest'
        },
        note: 'Go kurulu olmalıdır.'
      },
      'ligolo' => {
        group: 'Tünel / Proxy', label: 'Ligolo-ng', bins: %w[ligolo-ng],
        apt: 'ligolo-ng',
        fallback: {
          linux: 'go install github.com/Nicocha30/ligolo-ng/cmd/proxy@latest',
          macos: 'go install github.com/Nicocha30/ligolo-ng/cmd/proxy@latest',
          wsl: 'go install github.com/Nicocha30/ligolo-ng/cmd/proxy@latest'
        },
        note: 'Kali/Debian depolarında bulunur; diğer sistemlerde Go kuruluysa go install veya GitHub Releases (github.com/Nicocha30/ligolo-ng) kullanılır.'
      },
      'proxychains' => {
        group: 'Tünel / Proxy', label: 'ProxyChains', bins: %w[proxychains4 proxychains],
        apt: 'proxychains4', dnf: 'proxychains-ng', pacman: 'proxychains-ng',
        zypper: 'proxychains-ng', apk: 'proxychains-ng', brew: 'proxychains-ng'
      },
      'theharvester' => {
        group: 'OSINT / Recon', label: 'theHarvester', bins: %w[theHarvester theharvester],
        apt: 'theharvester',
        fallback: {
          linux: 'pipx install theHarvester', macos: 'pipx install theHarvester',
          wsl: 'pipx install theHarvester'
        }
      },
      'amass' => {
        group: 'OSINT / Recon', label: 'OWASP Amass', bins: %w[amass],
        winget: 'OWASP.Amass',
        apt: 'amass', pacman: 'amass', brew: 'amass',
        fallback: {
          linux: 'go install -v github.com/owasp-amass/amass/v4/cmd/amass@latest',
          macos: 'go install -v github.com/owasp-amass/amass/v4/cmd/amass@latest',
          wsl: 'go install -v github.com/owasp-amass/amass/v4/cmd/amass@latest'
        }
      },
      'subfinder' => {
        group: 'OSINT / Recon', label: 'Subfinder', bins: %w[subfinder],
        brew: 'subfinder',
        fallback: {
          linux: 'go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest',
          macos: 'go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest',
          wsl: 'go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest'
        },
        note: 'Go kurulu olmalıdır.'
      },
      'lynis' => {
        group: 'Savunma / Hardening', label: 'Lynis', bins: %w[lynis],
        apt: 'lynis', dnf: 'lynis', pacman: 'lynis', zypper: 'lynis', brew: 'lynis'
      },
      'rkhunter' => {
        group: 'Savunma / Hardening', label: 'rkhunter', bins: %w[rkhunter],
        apt: 'rkhunter', dnf: 'rkhunter', pacman: 'rkhunter', zypper: 'rkhunter', brew: 'rkhunter'
      },
      'chkrootkit' => {
        group: 'Savunma / Hardening', label: 'chkrootkit', bins: %w[chkrootkit],
        apt: 'chkrootkit', dnf: 'chkrootkit', pacman: 'chkrootkit', brew: 'chkrootkit'
      },
      'testssl.sh' => {
        group: 'Diğer', label: 'testssl.sh', bins: %w[testssl.sh testssl],
        apt: 'testssl.sh', brew: 'testssl',
        fallback: {
          linux: 'git clone --depth 1 https://github.com/drwetter/testssl.sh.git ~/testssl.sh && mkdir -p ~/.local/bin && ln -sf ~/testssl.sh/testssl.sh ~/.local/bin/testssl.sh',
          macos: 'git clone --depth 1 https://github.com/drwetter/testssl.sh.git ~/testssl.sh && mkdir -p ~/.local/bin && ln -sf ~/testssl.sh/testssl.sh ~/.local/bin/testssl.sh',
          wsl: 'git clone --depth 1 https://github.com/drwetter/testssl.sh.git ~/testssl.sh && mkdir -p ~/.local/bin && ln -sf ~/testssl.sh/testssl.sh ~/.local/bin/testssl.sh'
        }
      },
      'searchsploit' => {
        group: 'Diğer', label: 'searchsploit (Exploit-DB)', bins: %w[searchsploit],
        apt: 'exploitdb',
        fallback: {
          linux: 'git clone https://gitlab.com/exploit-database/exploitdb.git /opt/exploitdb && sudo ln -sf /opt/exploitdb/searchsploit /usr/local/bin/searchsploit',
          macos: 'git clone https://gitlab.com/exploit-database/exploitdb.git ~/exploitdb',
          wsl: 'git clone https://gitlab.com/exploit-database/exploitdb.git /opt/exploitdb && sudo ln -sf /opt/exploitdb/searchsploit /usr/local/bin/searchsploit'
        }
      },
      'wireshark' => {
        group: 'Yakalama / Analiz', label: 'Wireshark / tshark', bins: %w[tshark wireshark],
        winget: 'WiresharkFoundation.Wireshark', choco: 'wireshark',
        apt: 'tshark', dnf: 'wireshark-cli', pacman: 'wireshark-cli', zypper: 'wireshark-cli', apk: 'tshark',
        brew: 'wireshark', brew_cask: true,
        note: 'Windows\'ta canlı yakalama için Npcap da kurulmalıdır (Wireshark paketi önerir).'
      },
      'tcpdump' => {
        group: 'Yakalama / Analiz', label: 'tcpdump', bins: %w[tcpdump],
        apt: 'tcpdump', dnf: 'tcpdump', pacman: 'tcpdump', zypper: 'tcpdump', apk: 'tcpdump', brew: 'tcpdump'
      },
      'yara' => {
        group: 'Yakalama / Analiz', label: 'YARA', bins: %w[yara64 yara],
        winget: 'VirusTotal.YARA', choco: 'yara',
        brew: 'yara', apt: 'yara', dnf: 'yara', pacman: 'yara', zypper: 'yara'
      },
      'wkhtmltopdf' => {
        group: 'Rapor / Yardımcı', label: 'wkhtmltopdf (opsiyonel PDF)', bins: %w[wkhtmltopdf],
        choco: 'wkhtmltopdf', brew: 'wkhtmltopdf',
        apt: 'wkhtmltopdf', dnf: 'wkhtmltopdf', pacman: 'wkhtmltopdf', zypper: 'wkhtmltopdf'
      }
    }.freeze

    class << self
      def known_tool?(tool)
        CATALOG.key?(tool.to_s)
      end

      def meta_for(tool)
        CATALOG[tool.to_s]
      end

      # ── Ortam tespiti ────────────────────────────────────────────────
      def os_info
        if WINDOWS
          managers = %w[winget choco scoop].select { |m| ExecutableFinder.available?(m) }
          {
            platform: 'windows',
            label: "Windows (#{RUBY_PLATFORM})",
            elevated: root?,
            package_managers: managers,
            wsl: wsl_probe
          }
        elsif RUBY_PLATFORM =~ /darwin/i
          managers = %w[brew].select { |m| ExecutableFinder.available?(m) }
          {
            platform: 'macos',
            label: "macOS (#{RUBY_PLATFORM})",
            elevated: Process.uid.zero?,
            package_managers: managers
          }
        else
          distro = linux_distro
          managers = %w[apt-get dnf pacman zypper apk].select { |m| ExecutableFinder.available?(m) }
          {
            platform: 'linux',
            label: "Linux#{distro.empty? ? '' : " (#{distro})"}",
            elevated: Process.uid.zero?,
            package_managers: managers,
            distro: distro
          }
        end
      end

      def linux_distro
        return '' unless File.file?('/etc/os-release')
        txt = File.read('/etc/os-release') rescue ''
        line = txt.lines.find { |l| l.start_with?('PRETTY_NAME=') } || txt.lines.find { |l| l.start_with?('ID=') }
        line.to_s.sub(/\A[A-Z_]+=/, '').strip.delete('"')
      rescue StandardError
        ''
      end

      def root?
        return @root if defined?(@root) && @root_at && (Time.now - @root_at) < 30
        @root_at = Time.now
        @root = if WINDOWS
                  begin
                    _o, _e, st = Open3.capture3('net', 'session')
                    st.success?
                  rescue StandardError
                    false
                  end
                else
                  Process.uid.zero?
                end
      end

      def sudo_nopass?
        return @sudo_nopass if defined?(@sudo_nopass) && @sudo_at && (Time.now - @sudo_at) < 20
        @sudo_at = Time.now
        @sudo_nopass = begin
          require 'timeout'
          _o, _e, st = Timeout.timeout(3) { Open3.capture3('sudo', '-n', 'true') }
          st.success?
        rescue StandardError
          false
        end
      end

      # WSL gerçekten çalışıyor mu? wsl.exe dosyası olması yeterli değildir
      # (bozuk vhdx, eksik dağıtım vb. olabilir). Bu yüzden gerçek komut çalıştırılır.
      # wsl.exe çıktısı çoğunlukla UTF-16LE gelir; düzgün çözüp kontrol
      # karakterlerini temizler.
      def decode_wsl(raw)
        text = raw.to_s.dup
        if text.include?("\u0000")
          text.force_encoding('UTF-16LE')
          text = text.encode('UTF-8', invalid: :replace, undef: :replace, replace: '?')
        else
          text.force_encoding('UTF-8')
          text = text.encode('UTF-8', invalid: :replace, undef: :replace, replace: '?')
        end
        text.delete("\u0000").gsub(/[\u0001-\u0008\u000b\u000c\u000e-\u001f]/, '')
      rescue StandardError
        raw.to_s.delete("\u0000")
      end

      def status_ok?(status)
        status && status.success? == true
      end

      def wsl_probe
        return @wsl_probe if @wsl_probe && (Time.now - @wsl_at) < 20
        @wsl_at = Time.now
        unless WINDOWS
          return @wsl_probe = { available: false, usable: false, distros: [], message: 'WSL yalnızca Windows\'ta bulunur.' }
        end
        wsl_info = ExecutableFinder.probe('wsl')
        wsl_exe = wsl_info[:available] ? wsl_info[:path] : nil
        unless wsl_exe
          return @wsl_probe = { available: false, usable: false, distros: [], message: 'wsl.exe bulunamadı veya çalıştırılarak doğrulanamadı.', reason: wsl_info[:reason] }
        end
        require 'timeout'
        distros = []
        begin
          out, _err, st = Timeout.timeout(5) { Open3.capture3(wsl_exe, '-l', '-q') }
          if status_ok?(st)
            distros = decode_wsl(out).lines.map(&:strip).reject(&:empty?)
          end
        rescue StandardError
          distros = []
        end
        usable = false
        message = nil
        begin
          out, _err, st = Timeout.timeout(8) { Open3.capture3(wsl_exe, '-e', 'sh', '-c', 'echo __WSL_OK__') }
          decoded = decode_wsl(out)
          usable = status_ok?(st) && decoded.include?('__WSL_OK__')
          unless usable
            message = decoded.lines.map(&:strip).reject(&:empty?).first || 'WSL komutu başarısız oldu.'
          end
        rescue Timeout::Error
          message = 'WSL yanıt vermedi (zaman aşımı).'
        rescue StandardError => e
          message = e.message
        end
        apt = false
        sudo_nopass = false
        if usable
          begin
            _o, _e, st = Timeout.timeout(6) { Open3.capture3(wsl_exe, '-e', 'bash', '-lc', 'command -v apt-get >/dev/null 2>&1') }
            apt = status_ok?(st)
            _o2, _e2, st2 = Timeout.timeout(6) { Open3.capture3(wsl_exe, '-e', 'sudo', '-n', 'true') }
            sudo_nopass = status_ok?(st2)
          rescue StandardError
            apt = false
            sudo_nopass = false
          end
        end
        @wsl_probe = {
          available: true, usable: usable, distros: distros, message: message,
          apt: apt, sudo_nopass: sudo_nopass, verified: wsl_info[:verified] == true,
          path: wsl_exe, version: wsl_info[:version]
        }
      end

      # ── Kurulu tespiti ───────────────────────────────────────────────
      # WSL içinde adayı bulmakla kalmaz, araç özel probe argümanıyla
      # gerçekten çalıştırır; yalnızca command -v sonucuna güvenmez.
      def wsl_verify_script(tool_list)
        lines = []
        lines << '_nz_verify() {'
        lines << '  _nz_tool="$1"; _nz_alias="$2"; _nz_allow="$3"; shift 3'
        lines << '  _nz_path=$(command -v -- "$_nz_alias" 2>/dev/null) || return 1'
        lines << '  [ -n "$_nz_path" ] || return 1'
        lines << '  _nz_out=$("$_nz_path" "$@" 2>&1); _nz_rc=$?'
        lines << '  [ -n "$_nz_out" ] || return 1'
        lines << "  printf '%s' \"\$_nz_out\" | grep -qiE 'not found|not recognized|no such file|permission denied|access denied|exec format|cannot execute|command not found|is not compatible' && return 1"
        lines << '  if [ "$_nz_rc" -ne 0 ] && [ "$_nz_allow" != "1" ]; then return 1; fi'
        lines << '  printf "%s\t%s\n" "$_nz_tool" "$_nz_path"'
        lines << '  return 0'
        lines << '}'
        tool_list.each do |tool, meta|
          name = tool.to_s
          aliases = Array(meta ? meta[:bins] : [name]).map(&:to_s).reject(&:empty?).uniq
          aliases = [name] if aliases.empty?
          lines << '_nz_found=0'
          aliases.each do |al|
            plan = ExecutableFinder.probe_plan_for(al)
            allow = plan[:allow_nonzero] ? '1' : '0'
            attempts = Array(plan[:attempts])
            attempts = [['--version']] if attempts.empty?
            attempts.each do |args|
              arg_text = Array(args).map(&:to_s)
              next if arg_text.any? { |a| a.include?("\n") || a.include?("\0") }
              cmd = ['if [ "$_nz_found" = "0" ]; then', '_nz_verify',
                     Shellwords.escape(name), Shellwords.escape(al), allow,
                     *arg_text.map { |a| Shellwords.escape(a) },
                     '&& _nz_found=1; fi'].join(' ')
              lines << cmd
            end
          end
        end
        lines.join("\n")
      end

      # Tek WSL çağrısıyla birden çok aracı WSL içinde doğrulanmış olarak arar.
      def wsl_find_many(tool_list)
        return {} unless tool_list.any?
        probe = wsl_probe
        return {} unless probe[:usable]
        wsl_info = ExecutableFinder.probe('wsl')
        wsl_exe = wsl_info[:available] ? wsl_info[:path] : nil
        return {} unless wsl_exe
        script = wsl_verify_script(tool_list)
        require 'timeout'
        out, _err, st = Timeout.timeout(25) { Open3.capture3(wsl_exe, '-e', 'bash', '-lc', script) }
        return {} unless status_ok?(st)
        decode_wsl(out).lines.each_with_object({}) do |line, acc|
          name, path = line.chomp.split("\t", 2)
          acc[name] = path if name && path && !path.empty?
        end
      rescue StandardError
        {}
      end

      # { 'nmap' => { installed: true, path: '...', verified: true }, ... }
      def installed_map(tools)
        names = Array(tools).map(&:to_s).uniq
        result = {}
        missing = []
        names.each do |name|
          meta = CATALOG[name]
          aliases = Array(meta ? meta[:bins] : [name]).map(&:to_s).reject(&:empty?)
          aliases = [name] if aliases.empty?
          info = ExecutableFinder.probe(*aliases)
          if info[:available]
            result[name] = {
              installed: true, path: info[:path], source: 'local',
              verified: true, version: info[:version], reason: nil
            }
          else
            result[name] = {
              installed: false, path: nil, source: nil,
              verified: false, version: nil, reason: info[:reason]
            }
            missing << name
          end
        end
        if WINDOWS && missing.any?
          wsl_found = wsl_find_many(missing.map { |n| [n, CATALOG[n]] })
          missing.each do |name|
            next unless wsl_found[name]
            result[name] = {
              installed: true, path: "WSL: #{wsl_found[name]}", source: 'wsl',
              verified: true, version: nil, reason: nil
            }
          end
        end
        result
      end

      def installed?(tool)
        installed_map([tool])[tool.to_s][:installed]
      end

      def installed_with_path(tool)
        info = installed_map([tool])[tool.to_s] || { installed: false, path: nil }
        [info[:installed], info[:path]]
      end

      # ── Plan üretimi ─────────────────────────────────────────────────
      def catalog_status
        os = os_info
        groups = {}
        installed_count = 0
        total = 0
        status_map = installed_map(CATALOG.keys)
        CATALOG.each do |tool, meta|
          info = status_map[tool] || { installed: false, path: nil }
          plan = info[:installed] ? { manager: nil, command: nil, runnable: false, requires_admin: false, alternatives: [], messages: ['Araç zaten kurulu; doğrulandı: ' + info[:path].to_s] } : plan_for(tool, os)
          installed_count += 1 if info[:installed]
          total += 1
          groups[meta[:group]] ||= []
          groups[meta[:group]] << {
            tool: tool,
            label: meta[:label] || tool,
            installed: info[:installed],
            verified: info[:installed] == true,
            version: info[:version],
            reason: info[:reason],
            executable: info[:path],
            command: plan[:command],
            manager: plan[:manager],
            runnable: plan[:runnable],
            requires_admin: plan[:requires_admin],
            alternatives: plan[:alternatives],
            messages: plan[:messages],
            note: meta[:note]
          }
        end
        {
          status: 'ok',
          os: os,
          groups: groups,
          totals: { installed: installed_count, total: total }
        }
      end

      def plan_for(tool, os = nil)
        meta = CATALOG[tool.to_s]
        return { manager: nil, command: nil, argv: nil, runnable: false, requires_admin: false, alternatives: [], messages: ['Bilinmeyen araç.'] } unless meta
        os ||= os_info
        case os[:platform]
        when 'windows' then windows_plan(meta, os)
        when 'macos'   then macos_plan(meta, os)
        else                linux_plan(meta, os)
        end
      end

      def package_command(manager, pkg, prefix)
        case manager
        when 'apt-get'
          "#{prefix}DEBIAN_FRONTEND=noninteractive apt-get update -qq && #{prefix}DEBIAN_FRONTEND=noninteractive apt-get install -y #{pkg}"
        when 'dnf'    then "#{prefix}dnf install -y #{pkg}"
        when 'pacman' then "#{prefix}pacman -Sy --noconfirm #{pkg}"
        when 'zypper' then "#{prefix}zypper --non-interactive install #{pkg}"
        when 'apk'    then "#{prefix}apk add --no-cache #{pkg}"
        else nil
        end
      end

      def windows_plan(meta, os)
        managers = os[:package_managers] || []
        messages = []
        alts = []
        if meta[:winget]
          alts << "winget install -e --id #{meta[:winget]} --accept-source-agreements --accept-package-agreements"
        end
        alts << "choco install -y #{meta[:choco]}" if meta[:choco]

        if meta[:winget] && managers.include?('winget')
          cmd = "winget install -e --id #{meta[:winget]} --accept-source-agreements --accept-package-agreements"
          argv = ['winget', 'install', '-e', '--id', meta[:winget],
                  '--accept-source-agreements', '--accept-package-agreements', '--disable-interactivity']
          messages << 'Kurulum sonrası araç gerçek binary taramasıyla doğrulanır. Yönetici izni gerekirse Windows izin penceresi açılabilir.'
          return { manager: 'winget', command: cmd, argv: argv, runnable: true,
                   requires_admin: false, alternatives: alts - [cmd], messages: messages }
        end

        if meta[:choco] && managers.include?('choco')
          cmd = "choco install -y #{meta[:choco]}"
          if os[:elevated]
            return { manager: 'choco', command: cmd, argv: ['choco', 'install', '-y', meta[:choco]],
                     runnable: true, requires_admin: true, alternatives: alts - [cmd], messages: messages }
          else
            messages << "Chocolatey yönetici yetkisi ister. Yönetici PowerShell'de çalıştırın: #{cmd}"
            return { manager: 'choco', command: cmd, argv: nil, runnable: false,
                     requires_admin: true, alternatives: alts - [cmd], messages: messages }
          end
        end

        # Yerel paket yok: WSL üzerinden Linux kurulumu
        if meta[:apt] || meta.dig(:fallback, :wsl) || meta.dig(:fallback, :linux)
          return wsl_plan(meta, os, alts, messages)
        end

        if alts.any?
          messages << "Windows'ta otomatik paket yöneticisi bulunamadı. Komutlardan birini Yönetici PowerShell'de çalıştırın."
          return { manager: 'manual', command: alts.first, argv: nil, runnable: false,
                   requires_admin: true, alternatives: alts[1..], messages: messages }
        end

        messages << (meta[:note] || 'Bu araç için Windows kurulum komutu tanımlı değil.')
        { manager: nil, command: nil, argv: nil, runnable: false, requires_admin: false, alternatives: [], messages: messages }
      end

      def wsl_plan(meta, os, alts, messages)
        wsl = os[:wsl] || {}
        apt_pkg = meta[:apt]
        fallback_cmd = meta.dig(:fallback, :wsl) || meta.dig(:fallback, :linux)
        inner = if apt_pkg
                  "sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y #{apt_pkg}"
                else
                  fallback_cmd
                end
        unless inner
          messages << (meta[:note] || "#{meta[:label]} için otomatik kurulum komutu tanımlı değil.")
          return { manager: nil, command: nil, argv: nil, runnable: false, requires_admin: false, alternatives: alts, messages: messages }
        end
        inner_auto = if apt_pkg
                       "sudo -n DEBIAN_FRONTEND=noninteractive apt-get update -qq && sudo -n DEBIAN_FRONTEND=noninteractive apt-get install -y #{apt_pkg}"
                     end
        display = %(wsl -e bash -lc "#{inner.gsub('"', '\\"')}")
        alternatives = (alts + [fallback_cmd && apt_pkg ? fallback_cmd : nil, inner]).compact.uniq - [display]

        unless wsl[:usable]
          if wsl[:available]
            messages << "WSL çalışmıyor: #{wsl[:message].to_s[0, 200]} Düzeltmek için Yönetici PowerShell'de 'wsl --install -d Ubuntu' veya 'wsl --update' deneyin."
          else
            messages << "WSL kurulu görünmüyor. Yönetici PowerShell'de 'wsl --install -d Ubuntu' çalıştırıp yeniden başlatın."
          end
          messages << "Ardından WSL/Ubuntu terminalinde çalıştırın: #{inner}"
          return { manager: 'wsl', command: display, argv: nil, runnable: false,
                   requires_admin: true, alternatives: alternatives, messages: messages }
        end

        unless apt_pkg
          if fallback_cmd
            messages << 'Bu araç için WSL\'de apt paketi yok; komutu WSL/Ubuntu terminalinde çalıştırın.'
          else
            messages << (meta[:note] || 'WSL içinde kurulum komutu tanımlı değil.')
          end
          return { manager: 'wsl', command: display, argv: nil, runnable: false,
                   requires_admin: true, alternatives: alternatives, messages: messages }
        end

        unless wsl[:apt]
          messages << 'WSL dağıtımında apt-get bulunamadı; komutu WSL terminalinde çalıştırın.'
          return { manager: 'wsl', command: display, argv: nil, runnable: false,
                   requires_admin: true, alternatives: alternatives, messages: messages }
        end

        if wsl[:sudo_nopass]
          wsl_exe = wsl[:path] || ExecutableFinder.verified_path('wsl')
          argv = wsl_exe ? [wsl_exe, '-e', 'bash', '-lc', inner_auto] : nil
          { manager: 'wsl-apt', command: display, argv: argv,
            runnable: !argv.nil?, requires_admin: true, alternatives: alternatives, messages: messages }
        else
          messages << "WSL içinde sudo parola istiyor. Ubuntu terminalinde şu komutu çalıştırın: #{inner}"
          { manager: 'wsl-apt', command: display, argv: nil, runnable: false,
            requires_admin: true, alternatives: alternatives, messages: messages }
        end
      end

      def linux_plan(meta, os)
        messages = []
        managers = os[:package_managers] || []
        available_pkgs = {
          'apt-get' => meta[:apt], 'dnf' => meta[:dnf], 'pacman' => meta[:pacman],
          'zypper' => meta[:zypper], 'apk' => meta[:apk]
        }
        manager = %w[apt-get dnf pacman zypper apk].find { |m| managers.include?(m) && available_pkgs[m] }
        fallback_cmd = meta.dig(:fallback, :linux)
        alternatives = [fallback_cmd].compact

        if manager
          pkg = available_pkgs[manager]
          if os[:elevated]
            cmd = package_command(manager, pkg, '')
            return { manager: manager, command: cmd, argv: ['sh', '-lc', cmd], runnable: true,
                     requires_admin: true, alternatives: alternatives, messages: messages }
          end
          display = package_command(manager, pkg, 'sudo ')
          nopass = os.key?(:sudo_nopass) ? os[:sudo_nopass] : sudo_nopass?
          if nopass
            run_cmd = package_command(manager, pkg, 'sudo -n ')
            return { manager: manager, command: display, argv: ['sh', '-lc', run_cmd], runnable: true,
                     requires_admin: true, alternatives: alternatives, messages: messages }
          end
          messages << "sudo parola istiyor; komutu kendi terminalinizde çalıştırın: #{display}"
          return { manager: manager, command: display, argv: nil, runnable: false,
                   requires_admin: true, alternatives: alternatives, messages: messages }
        end

        if fallback_cmd
          messages << "Bu dağıtımın paket yöneticisinde hazır paket yok; komutu terminalde çalıştırın."
          return { manager: 'manual', command: fallback_cmd, argv: nil, runnable: false,
                   requires_admin: false, alternatives: [], messages: messages }
        end

        messages << (meta[:note] || "#{meta[:label]} için Linux kurulum komutu tanımlı değil.")
        { manager: nil, command: nil, argv: nil, runnable: false, requires_admin: false, alternatives: [], messages: messages }
      end

      def macos_plan(meta, os)
        messages = []
        brew = (os[:package_managers] || []).include?('brew')
        formula = meta[:brew]
        fallback_cmd = meta.dig(:fallback, :macos)
        alternatives = [fallback_cmd].compact
        if formula && brew
          cask = meta[:brew_cask]
          argv = ['brew', 'install'] + (cask ? ['--cask'] : []) + [formula]
          return { manager: 'brew', command: argv.join(' '), argv: argv, runnable: true,
                   requires_admin: false, alternatives: alternatives, messages: messages }
        end
        if formula && !brew
          messages << %(Homebrew bulunamadı. Kurulum için: /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)" Ardından: brew install #{meta[:brew_cask] ? '--cask ' : ''}#{formula})
        end
        if fallback_cmd
          messages << 'Alternatif komutu terminalde çalıştırın.'
          return { manager: 'manual', command: fallback_cmd, argv: nil, runnable: false,
                   requires_admin: false, alternatives: [], messages: messages }
        end
        messages << (meta[:note] || "#{meta[:label]} için macOS kurulum komutu tanımlı değil.")
        { manager: nil, command: nil, argv: nil, runnable: false, requires_admin: false, alternatives: [], messages: messages }
      end

      # ── Kurulum çalıştırma ───────────────────────────────────────────
      def install(tool, &block)
        key = tool.to_s
        meta = CATALOG[key]
        return { status: 'error', reason: 'unknown_tool', tool: key, installed: false } unless meta

        lines = []
        emit = lambda do |text|
          lines << text
          block.call(text) if block
        end

        installed, path = installed_with_path(key)
        if installed
          emit.call("[bilgi] #{meta[:label]} zaten kurulu: #{path}\n")
          return { status: 'already_installed', tool: key, installed: true, executable: path,
                   command: nil, message: "Zaten kurulu: #{path}", output: lines.join }
        end

        os = os_info
        plan = plan_for(key, os)
        emit.call("[bilgi] İşletim sistemi: #{os[:label]} | paket yöneticileri: #{(os[:package_managers] || []).join(', ').then { |s| s.empty? ? 'yok' : s }}\n")
        if plan[:command].to_s.empty?
          msg = (plan[:messages] || []).join(' ')
          emit.call("[hata] #{msg.empty? ? 'Bu araç için kurulum komutu tanımlı değil.' : msg}\n")
          return { status: 'unavailable', tool: key, installed: false, command: nil,
                   executable: nil, message: msg, messages: plan[:messages] || [], output: lines.join }
        end

        emit.call("$ #{plan[:command]}\n")
        unless plan[:runnable]
          msgs = plan[:messages] || []
          msgs.each { |m| emit.call("[manuel] #{m}\n") }
          emit.call("[manuel] Kurulum otomatik çalıştırılmadı. Yukarıdaki doğru komutu terminalinizde çalıştırın.\n")
          return { status: 'manual', tool: key, installed: false, command: plan[:command],
                   alternatives: plan[:alternatives] || [], messages: msgs,
                   message: msgs.join(' '), output: lines.join }
        end

        emit.call("[bilgi] Kurulum komutu çalıştırılıyor (zaman aşımı: #{plan[:timeout] || 600} sn)...\n")
        exit_ok = run_stream(plan[:argv], timeout: plan[:timeout] || 600) { |line| emit.call(line) }

        # Kurulum bitti; gerçek binary taramasını tazele ve doğrula.
        ExecutableFinder.clear_cache!
        @root = nil
        @wsl_probe = nil
        verified, new_path = installed_with_path(key)
        if !verified
          sleep 0.6
          ExecutableFinder.clear_cache!
          @wsl_probe = nil
          verified, new_path = installed_with_path(key)
        end

        if verified
          emit.call("[başarılı] #{meta[:label]} kuruldu ve doğrulandı: #{new_path}\n")
          status = 'completed'
        else
          emit.call("[başarısız] Komut #{exit_ok ? 'tamamlandı' : 'hata/zaman aşımı ile sonlandı'} ancak #{meta[:label]} binary'si hâlâ bulunamadı.\n")
          plan[:alternatives].to_a.each { |a| emit.call("[alternatif] #{a}\n") }
          status = 'failed'
        end
        {
          status: status, tool: key, installed: verified, executable: new_path,
          command: plan[:command], alternatives: plan[:alternatives] || [],
          messages: plan[:messages] || [], exit_ok: exit_ok,
          message: verified ? "#{meta[:label]} kuruldu ve doğrulandı: #{new_path}" : "Kurulum doğrulanamadı.",
          output: lines.join
        }
      rescue StandardError => e
        { status: 'error', tool: key, installed: false, reason: e.class.to_s,
          message: e.message.to_s[0, 300], output: lines.join }
      end

      # Komutu çalıştırır, satır satır yield eder. Zaman aşımında süreci sonlandırır.
      def run_stream(argv, timeout: 600)
        return false unless argv.is_a?(Array) && !argv.empty?
        ok = false
        timed_out = false
        pid = nil
        Open3.popen2e(*argv) do |_stdin, out, wait_thr|
          pid = wait_thr.pid
          reader = Thread.new do
            out.each_line do |line|
              text = line.to_s.encode('UTF-8', invalid: :replace, undef: :replace, replace: '?')
              yield text
            end
          end
          unless wait_thr.join(timeout)
            timed_out = true
            kill_process(pid)
            wait_thr.join(5)
          end
          reader.join(5)
          status = wait_thr.value rescue nil
          ok = !timed_out && status && status.success?
        end
        yield "[zaman aşımı] Komut #{timeout} saniyede tamamlanmadı ve sonlandırıldı.\n" if timed_out
        ok
      rescue StandardError => e
        yield "[hata] Komut çalıştırılamadı: #{e.message}\n"
        false
      end

      def kill_process(pid)
        return unless pid
        if WINDOWS
          system('taskkill', '/F', '/T', '/PID', pid.to_s, out: File::NULL, err: File::NULL)
        else
          begin
            Process.kill('TERM', pid)
            sleep 0.4
            Process.kill('KILL', pid)
          rescue StandardError
            nil
          end
        end
      rescue StandardError
        nil
      end
    end
  end
end
