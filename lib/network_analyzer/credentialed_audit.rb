# lib/network_analyzer/credentialed_audit.rb
# Uzak/hedef cihazda kimlik bilgisiyle salt-okunur paket/KB envanteri.
# Gerçek SSH bağlantısı (net-ssh) kullanılır; şifre/komut çıktıları asla
# loglanmaz veya API'ye döndürülmez. Besleme yoksa "eksik yama" iddiası üretilmez.

require 'json'
require 'timeout'
require 'socket'
require 'fileutils'
require 'rubygems/version'
require_relative 'vault_crypto'

begin
  require 'net/ssh'
rescue LoadError
  Net = defined?(Net) ? Net : Module.new unless defined?(Net)
end

module NetworkAnalyzer
  module CredentialedAudit
    VAULT_FILE = ENV['NETANALYZER_CREDENTIAL_VAULT'] ||
                 File.expand_path('../../config/credential_vault.json', __dir__)
    FEED_FILE = ENV['NETANALYZER_PATCH_FEED'] ||
                File.expand_path('../../config/patch_feed.json', __dir__)

    CHECKS = %w[transport os_info package_inventory patch_feed].freeze

    class << self
      def ssh_available?
        defined?(Net::SSH) && Net::SSH.respond_to?(:start)
      rescue
        false
      end

      def vault
        state = NetworkAnalyzer::VaultCrypto.read(VAULT_FILE)
        return { loaded: false, reason: state[:reason], path: VAULT_FILE } unless state[:ok]

        data = state[:data]
        return { loaded: false, reason: 'invalid_vault_format', path: VAULT_FILE } unless data.is_a?(Hash) && data['profiles'].is_a?(Hash)

        profiles = data['profiles'].each_with_object({}) do |(name, raw), map|
          next unless raw.is_a?(Hash)
          map[name.to_s] = {
            platform: raw['platform'].to_s.downcase,
            username: raw['username'].to_s,
            password: raw['password'].to_s,
            key_path: raw['key_path'].to_s,
            port: (raw['port'] || 22).to_i,
            timeout: (raw['timeout'] || 15).to_i,
            host_key_verify: raw['host_key_verify'] != false
          }
        end
        {
          loaded: true, path: VAULT_FILE, profiles: profiles,
          encrypted: state[:encrypted] == true,
          key_provider: state[:key_provider]
        }
      rescue => e
        { loaded: false, reason: "vault_error: #{e.message[0, 120]}", path: VAULT_FILE }
      end

      # Kasa içeriğini yalnızca yerel işlemler için okur. Şifre/anahtar
      # değerleri API'ye veya log'a dönmez.
      def vault_data
        state = NetworkAnalyzer::VaultCrypto.read(VAULT_FILE)
        state[:ok] ? state[:data] : {}
      end

      def persist_vault(data)
        NetworkAnalyzer::VaultCrypto.write(VAULT_FILE, data)
      end

      def patch_feed
        return { loaded: false, reason: 'patch_feed_unavailable', path: FEED_FILE } unless File.file?(FEED_FILE)
        data = JSON.parse(File.read(FEED_FILE))
        return { loaded: false, reason: 'invalid_feed_format', path: FEED_FILE } unless data.is_a?(Hash)

        {
          loaded: true,
          path: FEED_FILE,
          updated_at: data['updated_at'].to_s,
          packages: data['packages'].is_a?(Hash) ? data['packages'] : {},
          hotfixes: data['hotfixes'].is_a?(Hash) ? data['hotfixes'] : {}
        }
      rescue JSON::ParserError => e
        { loaded: false, reason: "invalid_feed_json: #{e.message[0, 120]}", path: FEED_FILE }
      rescue => e
        { loaded: false, reason: "feed_error: #{e.message[0, 120]}", path: FEED_FILE }
      end

      def status
        vault_state = vault
        feed_state = patch_feed
        vault_file_exists = File.file?(VAULT_FILE)
        vault_perms = vault_file_exists ? NetworkAnalyzer::VaultCrypto.permissions(VAULT_FILE) : nil
        key_perms = NetworkAnalyzer::VaultCrypto.key_permissions
        {
          local_audit: false,
          credentialed: true,
          transport: 'ssh',
          ssh_available: ssh_available?,
          winrm: { available: false, reason: 'winrm_transport_not_installed' },
          vault: {
            loaded: vault_state[:loaded], reason: vault_state[:reason],
            profiles: vault_state[:loaded] ? vault_state[:profiles].keys.sort : [],
            encrypted: vault_state[:encrypted] == true,
            key_provider: vault_state[:key_provider],
            key_file_present: File.file?(NetworkAnalyzer::VaultCrypto.key_file_path),
            vault_permissions: vault_perms,
            key_permissions: key_perms,
            plaintext_legacy: vault_state[:loaded] == true && vault_state[:encrypted] == false,
            algorithm: 'aes-256-gcm'
          },
          patch_feed: {
            loaded: feed_state[:loaded], reason: feed_state[:reason],
            updated_at: feed_state[:updated_at],
            packages: feed_state[:loaded] ? feed_state[:packages].keys.length : 0,
            hotfixes: feed_state[:loaded] ? feed_state[:hotfixes].keys.length : 0
          },
          simulated: false,
          notes: [
            'Kimlik bilgileri yalnızca yerel kasa dosyasından okunur; API/WS çıktısında asla görünmez.',
            'Kasa AES-256-GCM ile şifrelenir; anahtar ayrı dosyada tutulur (Windows DPAPI, Unix 0600) ve ilk kayıtta düz metin kasalar şifreli biçime taşınır.',
            'Patch feed yoksa yalnızca gerçek envanter gösterilir; eksik yama iddiası üretilmez.',
            'Windows hedefler OpenSSH + PowerShell üzerinden okunur; WinRM ayrıca kurulabilir.'
          ]
        }
      end

      # API'ye yalnızca meta veri döner; şifre/anahtar içeriği ASLA dahil edilmez.
      def profiles
        state = vault
        return [] unless state[:loaded]
        state[:profiles].map do |name, p|
          {
            name: name,
            platform: p[:platform].to_s.empty? ? 'linux' : p[:platform],
            username: p[:username].to_s,
            port: p[:port].to_i,
            timeout: p[:timeout].to_i,
            host_key_verify: p[:host_key_verify] != false,
            has_password: !p[:password].to_s.empty?,
            has_key: !p[:key_path].to_s.empty?,
            key_path: p[:key_path].to_s.empty? ? nil : p[:key_path]
          }
        end.sort_by { |x| x[:name] }
      rescue
        []
      end

      # Tarayıcıdan profil kaydetme. Şifre/anahtar yalnızca yerel kasaya yazılır.
      def save_profile(name, attrs)
        n = name.to_s.strip
        return { ok: false, reason: 'invalid_profile_name' } unless n.match?(/\A[A-Za-z0-9_.-]{1,64}\z/)
        attrs = attrs.is_a?(Hash) ? attrs : {}
        platform = attrs['platform'].to_s.downcase
        return { ok: false, reason: 'invalid_platform' } unless %w[linux windows network].include?(platform)

        username = attrs['username'].to_s.strip
        return { ok: false, reason: 'username_required' } if username.empty?
        password = attrs['password'].to_s
        key_path = attrs['key_path'].to_s.strip
        return { ok: false, reason: 'credential_required' } if password.empty? && key_path.empty?

        port = (attrs['port'] || 22).to_i
        return { ok: false, reason: 'invalid_port' } unless port.between?(1, 65_535)
        timeout = (attrs['timeout'] || 15).to_i
        return { ok: false, reason: 'invalid_timeout' } unless timeout.between?(1, 300)
        verify = ![false, 'false', '0', 0].include?(attrs['host_key_verify'])

        state = NetworkAnalyzer::VaultCrypto.read(VAULT_FILE)
        if state[:ok]
          data = state[:data]
        elsif File.file?(VAULT_FILE)
          # Şifre çözülemiyorsa mevcut kasayı ezme; fail-closed.
          return { ok: false, reason: state[:reason] || 'vault_unreadable' }
        else
          data = {}
        end
        data = {} unless data.is_a?(Hash)
        data['profiles'] = {} unless data['profiles'].is_a?(Hash)
        data['_note'] ||= 'Yerel kimlik bilgisi kasası. Depoya alınmaz; API şifre/anahtar içeriğini asla döndürmez.'
        data['profiles'][n] = {
          'platform' => platform, 'username' => username,
          'password' => password, 'key_path' => key_path,
          'port' => port, 'timeout' => timeout, 'host_key_verify' => verify
        }

        written = persist_vault(data)
        return { ok: false, reason: written[:reason] || 'vault_write_failed' } unless written[:ok]
        { ok: true, encrypted: written[:encrypted] == true,
          key_provider: written[:key_provider],
          profile: profiles.find { |p| p[:name] == n } }
      rescue => e
        { ok: false, reason: 'error', error: e.message[0, 160] }
      end

      def delete_profile(name)
        n = name.to_s.strip
        state = NetworkAnalyzer::VaultCrypto.read(VAULT_FILE)
        return { ok: false, reason: state[:reason] || 'vault_unreadable' } unless state[:ok]

        data = state[:data]
        data = {} unless data.is_a?(Hash)
        profiles_raw = data['profiles'].is_a?(Hash) ? data['profiles'] : {}
        return { ok: false, reason: 'profile_not_found' } unless profiles_raw.key?(n)

        profiles_raw.delete(n)
        data['profiles'] = profiles_raw
        written = persist_vault(data)
        return { ok: false, reason: written[:reason] || 'vault_write_failed' } unless written[:ok]
        { ok: true, deleted: n, remaining: profiles_raw.keys.sort }
      rescue => e
        { ok: false, reason: 'error', error: e.message[0, 160] }
      end

      # profile: kasa içindeki profil adı. progress: -> (pct, detail) { ... }
      def run(target, profile: 'auto', task_id: nil, progress: nil)
        started = Time.now
        vault_state = vault
        feed_state = patch_feed
        base = {
          task_id: task_id, target: target.to_s, profile: profile.to_s,
          status: 'skipped', source: 'credentialed_patch_audit',
          simulated: false, patch_feed_available: feed_state[:loaded],
          checks: [], findings: [], started_at: started.iso8601
        }
        notify = lambda { |pct, detail| progress&.call(pct, detail) }

        unless ssh_available?
          return base.merge(status: 'error', reason: 'net_ssh_unavailable',
                            note: 'net-ssh gem kurulu değil; credentialed okuma yapılamaz.')
        end
        unless vault_state[:loaded]
          return base.merge(status: 'error', reason: vault_state[:reason],
                            note: 'Kimlik bilgisi kasası yok; fail-closed.')
        end

        profiles = vault_state[:profiles]
        if profiles.empty?
          return base.merge(
            status: 'error', reason: 'credential_vault_empty',
            note: 'Kimlik bilgisi kasasında profil yok; önce Yetki/Kimlik sekmesinden bir profil oluşturun.'
          )
        end

        chosen = profile.to_s
        chosen = profiles.keys.first if chosen.empty? || chosen == 'auto'
        cred = profiles[chosen]
        unless cred
          return base.merge(status: 'error', reason: 'credential_profile_not_found',
                            profile: chosen, note: 'Geçerli bir credential profili seçilmedi.')
        end
        if cred[:username].to_s.empty? || (cred[:password].to_s.empty? && cred[:key_path].to_s.empty?)
          return base.merge(status: 'error', reason: 'credential_profile_incomplete',
                            profile: chosen, note: 'Profilde kullanıcı veya kimlik bilgisi eksik.')
        end
        if !cred[:key_path].to_s.empty? && !File.file?(cred[:key_path])
          return base.merge(status: 'error', reason: 'private_key_missing',
                            profile: chosen, note: 'Profildeki özel anahtar dosyası bulunamadı.')
        end

        platform = cred[:platform].empty? ? 'linux' : cred[:platform]
        commands = platform_commands(platform)
        checks = []
        findings = []

        notify.call(10, "#{target} SSH bağlantısı")
        session = Net::SSH.start(
          target.to_s, cred[:username],
          password: cred[:password].to_s.empty? ? nil : cred[:password],
          keys: cred[:key_path].to_s.empty? ? [] : [cred[:key_path]],
          port: cred[:port], timeout: cred[:timeout],
          verify_host_key: cred[:host_key_verify] ? :secure : :never
        )

        begin
          version = begin
            session.transport.server_version.version.to_s
          rescue
            ''
          end
          checks << check('transport', 'info', "SSH sunucu: #{version.empty? ? 'sürüm okunamadı' : version}", version)

          notify.call(30, 'OS envanteri okunuyor')
          os = ssh_exec(session, commands[:os], cred[:timeout])
          checks << check('os_info', os[:ok] ? 'info' : 'unknown',
                          os[:ok] ? 'OS envanteri okundu' : 'OS envanteri okunamadı',
                          combine(os))

          notify.call(55, 'Paket / hotfix envanteri okunuyor')
          inv = ssh_exec(session, commands[:inventory], cred[:timeout])
          checks << check('inventory', inv[:ok] ? 'info' : 'unknown',
                          inv[:ok] ? 'Paket/hotfix envanteri okundu' : 'Envanter okunamadı',
                          combine(inv))

          notify.call(75, 'Patch feed doğrulaması')
          if feed_state[:loaded]
            checks << check('patch_feed', 'info',
                            "Çevrimdışı feed yüklü (#{feed_state[:packages].length} paket / #{feed_state[:hotfixes].length} KB)",
                            "updated_at=#{feed_state[:updated_at]}")
            findings.concat(correlate(platform, combine(inv), feed_state, target))
          else
            checks << check('patch_feed', 'unknown',
                            'Patch feed yok; eksik yama yorumu yapılmaz.',
                            feed_state[:reason].to_s)
          end

          notify.call(95, 'Sonuçlar işleniyor')
        ensure
          begin; session.close; rescue; end
        end

        finished = Time.now
        base.merge(
          status: 'completed', platform: platform, profile: chosen,
          checks: checks, findings: findings,
          counts: { info: checks.count { |c| c[:status] == 'info' },
                    fail: checks.count { |c| c[:status] == 'fail' },
                    unknown: checks.count { |c| c[:status] == 'unknown' } },
          end_at: finished.iso8601, duration: (finished - started).round(2),
          note: feed_state[:loaded] ? nil : 'Patch feed olmadığı için yalnızca gerçek envanter raporlandı.'
        )
      rescue => e
        base.merge(status: 'error', reason: e.class.to_s,
                   error: e.message.to_s[0, 200],
                   note: 'Credentialed okuma başarısız; bulgu üretilmedi.')
      end

      def platform_commands(platform)
        case platform
        when 'windows'
          {
            os: "powershell.exe -NoProfile -Command \"Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber | ConvertTo-Json -Compress\"",
            inventory: "powershell.exe -NoProfile -Command \"Get-HotFix | Select-Object HotFixID,InstalledOn | ConvertTo-Json -Compress\""
          }
        when 'network'
          {
            os: 'show version',
            inventory: 'show version'
          }
        else
          {
            os: "cat /etc/os-release 2>/dev/null; uname -a",
            inventory: "if command -v dpkg-query >/dev/null 2>&1; then dpkg-query -W -f='${Package} ${Version}\\n' 2>/dev/null; elif command -v rpm >/dev/null 2>&1; then rpm -qa --qf '%{NAME} %{VERSION}\\n' 2>/dev/null; fi"
          }
        end
      end

      def ssh_exec(session, command, timeout)
        out = +''
        err = +''
        code = nil
        session.open_channel do |channel|
          channel.on_data { |_, data| out << data.to_s }
          channel.on_extended_data { |_, _, data| err << data.to_s }
          channel.on_request('exit-status') { |_, data| code = data.read_long }
          channel.exec(command)
        end
        Timeout.timeout(timeout) { session.loop }
        { ok: code.nil? ? !out.strip.empty? : code.zero?, output: out, error: err, code: code }
      rescue Timeout::Error
        { ok: false, output: '', error: "timeout_after_#{timeout}s", code: nil }
      rescue => e
        { ok: false, output: '', error: e.message.to_s[0, 160], code: nil }
      end

      def combine(execution)
        [execution[:output], execution[:error]].reject { |x| x.to_s.strip.empty? }.join("\n")
      end

      def check(id, status, detail, evidence)
        {
          id: id, status: status, detail: detail.to_s[0, 300],
          evidence: evidence.to_s[0, 1200], source: 'credentialed_ssh_command',
          verification: 'credentialed_command'
        }
      end

      def correlate(platform, inventory, feed, target)
        findings = []
        if platform == 'windows'
          installed = inventory.scan(/\bKB\d{6,}\b/i).map(&:upcase).uniq
          feed[:hotfixes].each do |kb, meta|
            next if installed.include?(kb.to_s.upcase)
            findings << finding(target, kb, meta, "Yüklü hotfix listesinde #{kb} yok.",
                                inventory, 'hotfix')
          end
        else
          packages = {}
          inventory.each_line do |line|
            parts = line.strip.split(/\s+/)
            packages[parts[0]] = parts[1] if parts.length >= 2
          end
          feed[:packages].each do |name, meta|
            installed = packages[name.to_s]
            fixed = meta.is_a?(Hash) ? meta['fixed_version'].to_s : meta.to_s
            next if installed.to_s.empty? || fixed.empty?
            next unless Gem::Version.correct?(installed) && Gem::Version.correct?(fixed)
            next unless Gem::Version.new(installed) < Gem::Version.new(fixed)
            findings << finding(target, name, meta,
                                "Kurulu sürüm #{installed}, feed'de düzeltilen sürüm #{fixed}.",
                                inventory, 'package')
          end
        end
        findings
      rescue
        []
      end

      def finding(target, key, meta, detail, evidence, kind)
        meta = {} unless meta.is_a?(Hash)
        {
          id: "credentialed_#{kind}_#{key}".gsub(/[^A-Za-z0-9_.-]/, '_'),
          target: target, target_ip: target, port: nil, service: 'credentialed',
          title: "Eksik yama: #{key}",
          severity: (meta['severity'] || 'medium').to_s,
          category: 'patch', source: 'credentialed_patch_audit',
          verification: 'credentialed_command', verified: true,
          evidence: evidence.to_s[0, 1200],
          description: detail,
          remediation: "Onaylı değişiklik süreciyle #{key} sürümünü uygulayın.",
          advisory: meta['advisory'].to_s,
          feed_source: File.basename(FEED_FILE)
        }
      end
    end
  end
end
