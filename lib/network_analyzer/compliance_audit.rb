require 'json'
require 'open3'
require 'securerandom'
require 'socket'
require 'timeout'
require 'tmpdir'

module NetworkAnalyzer
  # Yerel Compliance / Patch Audit motoru.
  # Yalnızca salt-okunur işletim sistemi komutlarını çalıştırır.
  # Nessus API/binary çağrılmaz; uzaktan credentialed tarama henüz yok.
  # Patch feed olmadığı için "eksik yama" iddiası üretilmez; sadece envanter çıkarılır.
  module ComplianceAudit
    STATUSES = %w[pass fail info unknown not_applicable].freeze

    CHECKS = [
      {
        id: 'os_info', title: 'İşletim sistemi envanteri', category: 'inventory',
        severity: 'info', platforms: %w[windows],
        profiles: %w[auto windows_hardening patch_inventory],
        kind: :ps, script: 'Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber,OSArchitecture | ConvertTo-Json -Compress',
        parser: 'os_info', timeout: 25
      },
      {
        id: 'patch_inventory', title: 'Yüklü hotfix envanteri (feed yok, eksik yama yorumu yapılmaz)',
        category: 'patch', severity: 'info', platforms: %w[windows],
        profiles: %w[auto patch_inventory],
        kind: :ps, script: 'Get-HotFix | Select-Object HotFixID,InstalledOn,Description | ConvertTo-Json -Compress -Depth 2',
        parser: 'patch_inventory', timeout: 45
      },
      {
        id: 'firewall_profiles', title: 'Windows Firewall profilleri',
        category: 'hardening', severity: 'high', platforms: %w[windows],
        profiles: %w[auto windows_hardening],
        kind: :ps, script: 'Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json -Compress',
        parser: 'windows_firewall', timeout: 25
      },
      {
        id: 'smb_signing', title: 'SMB sunucu imza zorunluluğu',
        category: 'hardening', severity: 'high', platforms: %w[windows],
        profiles: %w[auto windows_hardening],
        kind: :ps, script: 'Get-SmbServerConfiguration | Select-Object EnableSecuritySignature,RequireSecuritySignature | ConvertTo-Json -Compress',
        parser: 'smb_signing', timeout: 25
      },
      {
        id: 'uac', title: 'UAC (EnableLUA) durumu',
        category: 'hardening', severity: 'high', platforms: %w[windows],
        profiles: %w[auto windows_hardening],
        kind: :ps, script: "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name EnableLUA | Select-Object EnableLUA | ConvertTo-Json -Compress",
        parser: 'uac', timeout: 20
      },
      {
        id: 'autologon', title: 'Otomatik oturum açma (AutoAdminLogon)',
        category: 'hardening', severity: 'high', platforms: %w[windows],
        profiles: %w[auto windows_hardening],
        kind: :ps, script: "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon' | Select-Object AutoAdminLogon,DefaultUserName | ConvertTo-Json -Compress",
        parser: 'autologon', timeout: 20
      },
      {
        id: 'rdp', title: 'RDP erişimi (fDenyTSConnections)',
        category: 'hardening', severity: 'medium', platforms: %w[windows],
        profiles: %w[auto windows_hardening],
        kind: :ps, script: "Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' -Name fDenyTSConnections | Select-Object fDenyTSConnections | ConvertTo-Json -Compress",
        parser: 'rdp', timeout: 20
      },
      {
        id: 'password_policy', title: 'Parola politikası (net accounts)',
        category: 'hardening', severity: 'medium', platforms: %w[windows],
        profiles: %w[auto windows_hardening],
        kind: :cmd, command: 'net accounts',
        parser: 'password_policy', timeout: 20
      },
      {
        id: 'defender', title: 'Defender gerçek zamanlı koruma',
        category: 'hardening', severity: 'medium', platforms: %w[windows],
        profiles: %w[auto windows_hardening],
        kind: :ps, script: 'Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled | ConvertTo-Json -Compress',
        parser: 'defender', timeout: 30
      },
      {
        id: 'linux_os', title: 'İşletim sistemi envanteri',
        category: 'inventory', severity: 'info', platforms: %w[linux macos],
        profiles: %w[auto linux_hardening macos_hardening patch_inventory],
        kind: :cmd, command: 'uname -a',
        parser: 'linux_os', timeout: 15
      },
      {
        id: 'linux_patch_inventory', title: 'Yüklü paket envanteri (feed yok, eksik yama yorumu yapılmaz)',
        category: 'patch', severity: 'info', platforms: %w[linux],
        profiles: %w[auto patch_inventory],
        kind: :cmd,
        command: "if command -v dpkg-query >/dev/null 2>&1; then dpkg-query -W -f='${Package} ${Version}\\n' 2>/dev/null | head -40; elif command -v rpm >/dev/null 2>&1; then rpm -qa 2>/dev/null | head -40; else echo 'NO_PACKAGE_MANAGER'; fi",
        parser: 'linux_patch_inventory', timeout: 30
      },
      {
        id: 'sshd_hardening', title: 'sshd güvenlik ayarları',
        category: 'hardening', severity: 'high', platforms: %w[linux macos],
        profiles: %w[auto linux_hardening macos_hardening],
        kind: :cmd, command: "sshd -T 2>/dev/null | grep -E '^(permitrootlogin|passwordauthentication|permitemptypasswords)' || true",
        parser: 'sshd_hardening', timeout: 20
      },
      {
        id: 'linux_firewall', title: 'Linux firewall durumu',
        category: 'hardening', severity: 'high', platforms: %w[linux],
        profiles: %w[auto linux_hardening],
        kind: :cmd,
        command: "if command -v ufw >/dev/null 2>&1; then ufw status verbose 2>&1; elif command -v firewall-cmd >/dev/null 2>&1; then firewall-cmd --state 2>&1; else echo 'NO_FIREWALL_TOOL'; fi",
        parser: 'linux_firewall', timeout: 20
      },
      {
        id: 'macos_sip', title: 'macOS System Integrity Protection',
        category: 'hardening', severity: 'high', platforms: %w[macos],
        profiles: %w[auto macos_hardening],
        kind: :cmd, command: 'csrutil status 2>&1',
        parser: 'macos_sip', timeout: 20
      },
      {
        id: 'macos_firewall', title: 'macOS Application Firewall globalstate',
        category: 'hardening', severity: 'high', platforms: %w[macos],
        profiles: %w[auto macos_hardening],
        kind: :cmd, command: 'defaults read /Library/Preferences/com.apple.alf globalstate 2>&1',
        parser: 'macos_firewall', timeout: 20
      }
    ].freeze

    PROFILES = [
      { id: 'auto', description: 'Çalışan platform için geçerli tüm gerçek kontroller' },
      { id: 'windows_hardening', description: 'Windows yerel hardening kontrolleri' },
      { id: 'linux_hardening', description: 'Linux yerel hardening kontrolleri' },
      { id: 'macos_hardening', description: 'macOS yerel hardening kontrolleri' },
      { id: 'patch_inventory', description: 'Yalnızca gerçek yüklü paket/hotfix envanteri' }
    ].freeze

    def self.platform
      if RUBY_PLATFORM =~ /mingw|mswin|windows/i
        'windows'
      elsif RUBY_PLATFORM =~ /darwin/i
        'macos'
      else
        'linux'
      end
    end

    def self.status
      {
        local_audit: true,
        nessus_api: false,
        nessus_binary: false,
        remote_credentialed: false,
        patch_feed_available: false,
        simulated: false,
        platform: platform,
        profiles: PROFILES,
        check_count: CHECKS.length,
        local_targets: (['127.0.0.1', '::1', 'localhost'] +
                        Socket.ip_address_list.map { |a| a.ip_address.to_s }).uniq,
        notes: [
          'Tüm kontroller salt-okunur OS komutlarıyla yapılır; dosya yazılmaz, servis kurulmaz.',
          'Target alanı uzak hedef değildir; yalnızca 127.0.0.1, localhost veya bu makinenin IP adresleri kabul edilir.',
          'Patch feed olmadığı için yalnızca yüklü yamalar listelenir; "eksik yama" iddiası üretilmez.',
          'Uzaktan credentialed patch audit için kimlik bilgisi kasası ve patch feed gerekir; bu modül şimdilik yereldir.',
          'Komut çalışmazsa status:unknown döner; başarısızlık pass veya fail olarak raporlanmaz.'
        ]
      }
    end

    def self.safe_text(value)
      str = value.to_s.dup
      return str.encode(Encoding::UTF_8) if str.valid_encoding? && str.encoding != Encoding::UTF_8
      return str if str.valid_encoding?

      if platform == 'windows'
        %w[CP857 CP850].each do |enc|
          begin
            converted = str.dup.force_encoding(enc).encode(Encoding::UTF_8)
            return converted if converted.valid_encoding?
          rescue
            next
          end
        end
      end
      str.force_encoding(Encoding::UTF_8).encode(Encoding::UTF_8, invalid: :replace, undef: :replace, replace: '?')
    rescue
      value.to_s.b.gsub(/[^\x20-\x7E\r\n\t]/, '?').force_encoding(Encoding::UTF_8)
    end

    def self.clip(value, limit = 1200)
      safe_text(value).gsub("\r\n", "\n")[0, limit]
    end

    def self.parse_json(output)
      JSON.parse(safe_text(output).sub(/\A\xEF\xBB\xBF/, '').strip)
    rescue
      nil
    end

    def self.json_value(value, key)
      return nil unless value.is_a?(Hash)
      value[key.to_s] || value[key.to_sym]
    end

    def self.truthy?(value)
      [1, true, '1', 'true', 'True', 'TRUE'].include?(value)
    end

    def self.falsy?(value)
      [0, false, '0', 'false', 'False', 'FALSE'].include?(value)
    end

    def self.result(status, detail, evidence)
      {
        status: STATUSES.include?(status.to_s) ? status.to_s : 'unknown',
        detail: clip(detail, 400),
        evidence: clip(evidence, 1200)
      }
    end

    def self.run_command(check, temp_script = nil)
      timeout = check[:timeout].to_i.positive? ? check[:timeout].to_i : 20
      cmd = if check[:kind] == :ps && temp_script
              "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"#{temp_script}\""
            else
              check[:command].to_s
            end
      return { ok: false, output: '', error: 'empty_command', code: nil } if cmd.strip.empty?

      stdout, stderr, status = Timeout.timeout(timeout) { Open3.capture3(cmd) }
      {
        ok: status.success?,
        output: safe_text(stdout),
        error: safe_text(stderr),
        code: status.exitstatus
      }
    rescue Timeout::Error
      { ok: false, output: '', error: "timeout_after_#{timeout}s", code: nil }
    rescue => e
      { ok: false, output: '', error: e.message.to_s[0, 200], code: nil }
    end

    def self.evaluate(check, execution)
      output = safe_text(execution[:output])
      err = safe_text(execution[:error]).strip
      raw = output.strip.empty? ? err : output
      parsed = parse_json(output)

      case check[:parser]
      when 'os_info'
        name = json_value(parsed, 'Caption') || json_value(parsed, 'Version')
        detail = name ? "#{json_value(parsed, 'Caption')} #{json_value(parsed, 'Version')} (#{json_value(parsed, 'BuildNumber')})" : 'OS envanteri okundu'
        result('info', detail, raw)

      when 'patch_inventory'
        rows = parsed.is_a?(Array) ? parsed : (parsed ? [parsed] : [])
        ids = rows.map { |r| json_value(r, 'HotFixID') }.compact.map(&:to_s).reject(&:empty?)
        detail = "#{rows.length} hotfix kaydı okundu; patch feed olmadan eksik yama yorumu yapılmaz."
        result('info', detail, ids.empty? ? raw : ids.first(15).join(', '))

      when 'windows_firewall'
        rows = parsed.is_a?(Array) ? parsed : (parsed ? [parsed] : [])
        if rows.empty?
          result('unknown', 'Firewall profili okunamadı', raw)
        elsif rows.any? { |r| json_value(r, 'Enabled').nil? }
          result('unknown', 'Firewall profil durumu okunamadı', raw)
        else
          off = rows.select { |r| falsy?(json_value(r, 'Enabled')) }
                    .map { |r| json_value(r, 'Name').to_s }.reject(&:empty?)
          if off.empty?
            result('pass', 'Tüm firewall profilleri açık', raw)
          else
            result('fail', "Kapalı profiller: #{off.join(', ')}", raw)
          end
        end

      when 'smb_signing'
        enabled = json_value(parsed, 'EnableSecuritySignature')
        required = json_value(parsed, 'RequireSecuritySignature')
        if enabled.nil? && required.nil?
          result('unknown', 'SMB imza ayarları okunamadı', raw)
        elsif falsy?(enabled) || falsy?(required)
          result('fail', "Enable=#{enabled.inspect}, Require=#{required.inspect}", raw)
        else
          result('pass', 'SMB imzası etkin/zorunlu', raw)
        end

      when 'uac'
        lua = json_value(parsed, 'EnableLUA')
        if falsy?(lua)
          result('fail', 'EnableLUA=0', raw)
        elsif truthy?(lua)
          result('pass', 'EnableLUA=1', raw)
        else
          result('unknown', 'EnableLUA okunamadı', raw)
        end

      when 'autologon'
        auto = json_value(parsed, 'AutoAdminLogon')
        user = json_value(parsed, 'DefaultUserName').to_s
        if truthy?(auto)
          result('fail', "AutoAdminLogon=1 (#{user.empty? ? 'kullanıcı belirtilmedi' : user})", raw)
        elsif falsy?(auto)
          result('pass', 'AutoAdminLogon kapalı', raw)
        elsif parsed.is_a?(Hash) && auto.nil? && user.empty?
          result('pass', 'AutoAdminLogon değeri tanımlı değil (varsayılan kapalı)', raw)
        else
          result('unknown', 'AutoAdminLogon okunamadı', raw)
        end

      when 'rdp'
        deny = json_value(parsed, 'fDenyTSConnections')
        if falsy?(deny)
          result('fail', 'RDP etkin (fDenyTSConnections=0)', raw)
        elsif truthy?(deny)
          result('pass', 'RDP kapalı (fDenyTSConnections=1)', raw)
        else
          result('unknown', 'RDP durumu okunamadı', raw)
        end

      when 'password_policy'
        min_match = output.match(/(?:Minimum password length|En kısa parola uzunluğu|En az parola uzunluğu|Minimum parola uzunlugu)\s*:\s*(\d+)/i)
        max_match = output.match(/(?:Maximum password age|Parola geçerlilik süresi üst sınırı|Maksimum parola yaşı|Maksimum parola yasi)\s*(?:\(days\)|\(gün\)|\(gun\))?\s*:\s*(\d+)/i)
        if !min_match && !max_match
          result('unknown', 'Parola politikası alanları ayrıştırılamadı', raw)
        else
          min = min_match ? min_match[1].to_i : nil
          max = max_match ? max_match[1].to_i : nil
          bad = []
          bad << "min_length=#{min}" if min && min < 12
          bad << "max_age=#{max}" if max && max > 90
          if bad.empty?
            result('pass', "min=#{min || '?'}, max_age=#{max || '?'}", raw)
          else
            result('fail', "Politika eşiği altında: #{bad.join(', ')}", raw)
          end
        end

      when 'defender'
        av = json_value(parsed, 'AntivirusEnabled')
        rt = json_value(parsed, 'RealTimeProtectionEnabled')
        if av.nil? && rt.nil?
          result('unknown', 'Defender durum bilgisi okunamadı', raw)
        elsif falsy?(av) || falsy?(rt)
          result('fail', "Antivirus=#{av.inspect}, RealTime=#{rt.inspect}", raw)
        else
          result('pass', 'Defender etkin', raw)
        end

      when 'linux_os'
        result('info', output.lines.first.to_s.strip.empty? ? 'uname okundu' : output.lines.first.to_s.strip, raw)

      when 'linux_patch_inventory'
        if output.include?('NO_PACKAGE_MANAGER')
          result('unknown', 'Paket yöneticisi bulunamadı', raw)
        else
          lines = output.lines.map(&:strip).reject(&:empty?)
          result('info', "#{lines.length} paket kaydı okundu; patch feed olmadan eksik yama yorumu yapılmaz.", lines.first(15).join(', '))
        end

      when 'sshd_hardening'
        lines = output.lines.map(&:strip).reject(&:empty?)
        if lines.empty?
          result('not_applicable', 'sshd -T çıktı yok; SSH sunucusu yok veya okunamadı', raw)
        else
          bad = lines.select do |line|
            line.match?(/^permitrootlogin\s+yes/i) ||
              line.match?(/^permitemptypasswords\s+yes/i) ||
              line.match?(/^passwordauthentication\s+yes/i)
          end
          if bad.empty?
            result('pass', 'sshd politika kontrolleri geçti', raw)
          else
            result('fail', "Riskli ayarlar: #{bad.join('; ')}", raw)
          end
        end

      when 'linux_firewall'
        if output.include?('NO_FIREWALL_TOOL')
          result('unknown', 'ufw/firewall-cmd bulunamadı', raw)
        elsif output.match?(/inactive|not running|state\s+off/i)
          result('fail', 'Firewall kapalı', raw)
        elsif output.match?(/active|running/i)
          result('pass', 'Firewall açık', raw)
        else
          result('unknown', 'Firewall durumu yorumlanamadı', raw)
        end

      when 'macos_sip'
        if output.match?(/disabled/i)
          result('fail', 'SIP kapalı', raw)
        elsif output.match?(/enabled/i)
          result('pass', 'SIP açık', raw)
        else
          result('unknown', 'SIP durumu okunamadı', raw)
        end

      when 'macos_firewall'
        value = output.strip[/\d+/]
        if value == '0'
          result('fail', 'Application Firewall kapalı', raw)
        elsif value && value.to_i > 0
          result('pass', "Application Firewall globalstate=#{value}", raw)
        else
          result('unknown', 'Firewall globalstate okunamadı', raw)
        end

      else
        result('unknown', 'Bilinmeyen kontrol ayrıştırıcısı', raw)
      end
    end

    def self.selected_checks(profile)
      plat = platform
      prof = profile.to_s.empty? ? 'auto' : profile.to_s
      CHECKS.select do |check|
        next false unless Array(check[:platforms]).include?(plat)
        prof == 'auto' || Array(check[:profiles]).include?(prof)
      end
    end

    def self.run(target:, profile: 'auto', task_id: nil, cancelled: nil, on_progress: nil)
      started = Time.now
      checks_out = []
      selected = selected_checks(profile)
      cancelled_call = lambda { cancelled && cancelled.call }

      emit = lambda do |stage, progress, detail|
        on_progress&.call({ task_id: task_id, stage: stage, progress: progress, detail: detail })
      end

      emit.call('start', 5, "#{selected.length} yerel kontrol hazır")

      selected.each_with_index do |check, idx|
        if cancelled_call.call
          return finalize(task_id, target, profile, checks_out, started, 'cancelled', selected)
        end

        temp_script = nil
        begin
          if check[:kind] == :ps
            temp_script = File.join(Dir.tmpdir, "na_compliance_#{SecureRandom.hex(6)}.ps1")
            File.write(temp_script, check[:script].to_s, mode: 'wb')
          end
          execution = run_command(check, temp_script)
          evaluated = evaluate(check, execution)
          entry = {
            id: check[:id], title: check[:title], category: check[:category],
            severity: check[:severity], status: evaluated[:status],
            detail: evaluated[:detail], evidence: evaluated[:evidence],
            source: 'local_readonly_os_command',
            verification: execution[:ok] ? 'real_os_command' : 'command_failed',
            command: check[:kind] == :ps ? check[:script].to_s[0, 240] : check[:command].to_s[0, 240],
            exit_code: execution[:code]
          }
          checks_out << entry
          emit.call('check', 5 + ((idx + 1).to_f / selected.length * 90).round, "#{check[:id]}: #{evaluated[:status]}")
        ensure
          temp_script && File.delete(temp_script) rescue nil
        end
      end

      status = cancelled_call.call ? 'cancelled' : 'completed'
      finalize(task_id, target, profile, checks_out, started, status, selected)
    end

    def self.finalize(task_id, target, profile, checks, started, status, selected)
      counts = STATUSES.each_with_object({}) { |s, h| h[s] = checks.count { |c| c[:status] == s } }
      overall = if counts['fail'] > 0
                  'fail'
                elsif counts['unknown'] > 0
                  'unknown'
                elsif counts['pass'] > 0
                  'pass'
                elsif checks.empty?
                  'not_applicable'
                else
                  counts['info'] > 0 ? 'info' : 'not_applicable'
                end
      {
        task_id: task_id,
        target: target,
        profile: profile,
        platform: platform,
        status: status,
        started_at: started.iso8601,
        end_at: Time.now.iso8601,
        duration: (Time.now - started).round(2),
        planned_checks: selected.length,
        checks: checks,
        counts: counts,
        overall: overall,
        simulated: false,
        source: 'local_compliance_audit',
        remote_credentialed: false,
        patch_feed_available: false,
        note: 'Salt-okunur yerel OS komutları. Patch feed yok; eksik yama iddiası üretilmez. Uzaktan credentialed denetim henüz yok.'
      }
    end
  end
end
