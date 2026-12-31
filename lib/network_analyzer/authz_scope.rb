# lib/network_analyzer/authz_scope.rb
# Yetki kapsamı (authorization scope) kapısı.
# Saldırı/vuln modülleri yalnızca tanımlı yetkili hedeflere karşı çalışır.
# Kapsam yoksa fail-closed: işlem reddedilir, "simülasyon" yapılmaz.

require 'ipaddr'
require 'json'
require 'fileutils'
require 'open3'
require 'time'
require 'socket'
require_relative 'executable_finder'

module NetworkAnalyzer
  module AuthzScope
    SCOPE_FILE = ENV['NETANALYZER_SCOPE_FILE'] ||
                 File.expand_path('../../config/authorized_scope.json', __dir__)
    AUDIT_FILE = ENV['NETANALYZER_AUDIT_FILE'] ||
                 File.expand_path('../../log/authorized_actions.jsonl', __dir__)

    # Yerel ağ üzerindeki cihazlara yalnızca okunur/ağ tabanlı kontrollerde
    # otomatik izin verilir. Yıkıcı/saldırı eylemleri kapsam dosyasına özel giriş ister.
    LOCAL_NETWORK_ACTIONS = %w[scan vuln compliance credentialed].freeze
    # Yerel makine üzerindeki salt-okunur/pasif denetimler ve sınırlı yük testi
    # için kapsam dosyasında eylem izinliyse otomatik yerel izin verilir.
    LOCAL_MACHINE_ACTIONS = %w[compliance mitm loadtest].freeze
    VALID_ACTIONS = %w[scan vuln compliance credentialed flood exploit pivot impact phishing loadtest mitm].freeze

    class << self
      # Kapsam: { "engagement": "...", "authorized_at": "...", "expires_at": "...",
      #           "targets": ["192.168.1.0/24", "example.com"],
      #           "allowed_actions": ["scan","vuln","flood","exploit","pivot"] }
      def load_scope
        return { loaded: false, reason: 'scope_file_missing', path: SCOPE_FILE } unless File.file?(SCOPE_FILE)
        raw = File.read(SCOPE_FILE)
        data = JSON.parse(raw)
        return { loaded: false, reason: 'invalid_scope_format', path: SCOPE_FILE } unless data.is_a?(Hash)

        targets = Array(data['targets']).map { |t| t.to_s.strip }.reject(&:empty?)
        return { loaded: false, reason: 'no_targets_configured', path: SCOPE_FILE } if targets.empty?

        expires = data['expires_at'].to_s
        if !expires.empty? && Time.parse(expires) < Time.now
          return { loaded: false, reason: 'scope_expired', path: SCOPE_FILE, expires_at: expires }
        end

        {
          loaded: true,
          path: SCOPE_FILE,
          engagement: data['engagement'].to_s,
          authorized_at: data['authorized_at'].to_s,
          expires_at: expires,
          targets: targets,
          allowed_actions: Array(data['allowed_actions']).map(&:to_s),
          operator: data['operator'].to_s
        }
      rescue JSON::ParserError => e
        { loaded: false, reason: "invalid_json: #{e.message[0, 120]}", path: SCOPE_FILE }
      rescue => e
        { loaded: false, reason: "load_error: #{e.message[0, 120]}", path: SCOPE_FILE }
      end

      # Bu makinenin kendi adresleri: salt-okunur yerel denetimler için
      # kapsam dosyasına ek önce gerek yok. Uzak host değildir.
      def local_machine_target?(target)
        value = target.to_s.strip.downcase
        return true if %w[127.0.0.1 ::1 localhost].include?(value)
        Socket.ip_address_list.any? { |addr| addr.ip_address.to_s.downcase == value }
      rescue
        false
      end

      # Bu makinenin bağlı olduğu yerel ağların CIDR listesi (192.168.x,
      # 172.16-31.x, 10.x veya 169.254.x olabilir). Uzak/public IP dahil edilmez.
      # Netmask Socket.ip_address_list'te yok; gerçek prefix OS'tan okunur.
      def local_networks
        cached = @local_networks_cache
        return cached[:value] if cached && Time.now - cached[:at] < 30

        prefixes = interface_prefixes
        nets = Socket.ip_address_list.filter_map do |iface|
          address = iface.ip_address.to_s
          ip = IPAddr.new(address)
          next unless ip.ipv4? && (ip.private? || ip.link_local?)
          prefix = prefixes[address].to_i
          # Prefix okunamazsa fail-closed: sadece o IP'nin kendisi.
          prefix = 32 unless prefix.between?(1, 32)
          "#{ip.mask(prefix)}/#{prefix}"
        rescue
          nil
        end.uniq

        @local_networks_cache = { value: nets, at: Time.now }
        nets
      end

      # IP -> prefix eşlemesi. Windows'ta Get-NetIPAddress, Linux'ta ip addr,
      # macOS'ta ifconfig kullanılır. Komut çalışmazsa boş hash döner.
      def interface_prefixes
        if Gem.win_platform?
          out, status = Open3.capture2(
            'powershell', '-NoProfile', '-NonInteractive', '-Command',
            'Get-NetIPAddress -AddressFamily IPv4 | Select-Object IPAddress,PrefixLength | ConvertTo-Json -Compress'
          )
          return {} unless status.success?
          rows = JSON.parse(out)
          Array(rows).each_with_object({}) do |row, map|
            prefix = row['PrefixLength'].to_i
            map[row['IPAddress'].to_s] = prefix if prefix.between?(1, 32)
          end
        elsif (ip_info = NetworkAnalyzer::ExecutableFinder.probe('ip'))[:available]
          out, status = Open3.capture2(ip_info[:path], '-4', '-o', 'addr', 'show')
          return {} unless status.success?
          out.scan(%r{inet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)}).each_with_object({}) do |(ip, prefix), map|
            map[ip] = prefix.to_i if prefix.to_i.between?(1, 32)
          end
        elsif (ifc_info = NetworkAnalyzer::ExecutableFinder.probe('ifconfig'))[:available]
          out, status = Open3.capture2(ifc_info[:path])
          return {} unless status.success?
          out.scan(/inet\s+(\d+\.\d+\.\d+\.\d+)\s+netmask\s+(0x[0-9a-f]+)/i).each_with_object({}) do |(ip, hex), map|
            prefix = hex.to_i(16).to_s(2).count('1')
            map[ip] = prefix if prefix.between?(1, 32)
          end
        else
          {}
        end
      rescue
        {}
      end

      def local_network_target?(target)
        value = target.to_s.strip
        return false if value.empty?
        return true if local_machine_target?(value)
        addr = IPAddr.new(value)
        return false unless addr.ipv4? && (addr.private? || addr.link_local?)
        # CIDR hedefi yalnızca yerel ağın kendisi veya alt ağıysa kabul edilir.
        return local_networks.any? { |cidr| IPAddr.new(cidr).include?(addr) } if value.include?('/')
        local_networks.any? { |cidr| IPAddr.new(cidr).include?(addr) }
      rescue IPAddr::InvalidAddressError
        false
      end

      # Tek bir IP için ait olduğu yerel ağ CIDR'ini döner.
      def local_network_for(target)
        addr = IPAddr.new(target.to_s.strip)
        local_networks.find { |cidr| IPAddr.new(cidr).include?(addr) }
      rescue
        nil
      end

      # Hedef gerçekten kapsam içinde mi? IP/CIDR/hostname destekler.
      def authorized?(target, action = nil)
        scope = load_scope
        return [false, scope[:reason] || 'scope_not_loaded'] unless scope[:loaded]

        if action && !scope[:allowed_actions].empty? && !scope[:allowed_actions].include?(action.to_s)
          return [false, "action_not_authorized: #{action}"]
        end

        t = target.to_s.strip
        return [false, 'empty_target'] if t.empty?

        # Yerel compliance/mitm/loadtest yalnızca bu makinede çalışır; ağa çıkmaz
        # veya allowlist+hard cap sınırlıdır. Uzak hedefler özel kapsam girişi ister.
        if LOCAL_MACHINE_ACTIONS.include?(action.to_s) && local_machine_target?(t)
          return [true, scope.merge(local_machine_target: true)]
        end

        # Yerel modem/switch/firewall gibi cihazlar: yalnızca ağ tabanlı
        # okunur kontroller. Flood/exploit/impact için özel kapsam girişi gerekir.
        if LOCAL_NETWORK_ACTIONS.include?(action.to_s) && local_network_target?(t)
          return [true, scope.merge(local_network_target: true)]
        end

        # Hostname: tam eşleşme veya alt domain
        if t.match?(/\A[a-zA-Z0-9.\-]+\z/)
          scope[:targets].each do |allowed|
            next if allowed.include?('/') || allowed.match?(/\A\d+\.\d+\.\d+\.\d+\z/)
            return [true, scope] if t.casecmp?(allowed) || t.downcase.end_with?(".#{allowed.downcase}")
          end
          # IP olarak da denenebilir (örn. "127.0.0.1" yukarıdaki regex'e uyar)
        end

        # IP / CIDR eşleşmesi
        begin
          addr = IPAddr.new(t)
          scope[:targets].each do |allowed|
            begin
              return [true, scope] if IPAddr.new(allowed).include?(addr)
            rescue IPAddr::InvalidAddressError
              next
            end
          end
        rescue IPAddr::InvalidAddressError
          # hostname idi, eşleşmedi
        end

        [false, 'target_out_of_scope']
      end

      # Her saldırı eylemi gerçek bir denetim kaydı bırakır.
      def audit_action(action:, target:, task_id: nil, result: nil, operator: nil)
        scope = load_scope
        entry = {
          timestamp: Time.now.utc.iso8601,
          event: action.to_s,
          target: target.to_s,
          task_id: task_id,
          operator: operator || scope[:operator].to_s,
          engagement: scope[:engagement].to_s,
          scope_authorized: scope[:loaded],
          result: result.is_a?(Hash) ? result.transform_keys(&:to_s) : result.to_s
        }
        begin
          FileUtils.mkdir_p(File.dirname(AUDIT_FILE))
          File.open(AUDIT_FILE, 'a') { |f| f.puts(entry.to_json) }
        rescue => e
          # Denetim yazılamıyorsa işlem güvenli değildir — çağıran bunu kontrol eder.
          return { logged: false, error: e.message[0, 160] }
        end
        { logged: true, file: AUDIT_FILE }
      end

      def status
        scope = load_scope
        scope.merge(
          audit_file: AUDIT_FILE,
          audit_writable: begin
            FileUtils.mkdir_p(File.dirname(AUDIT_FILE))
            File.writable?(File.dirname(AUDIT_FILE))
          rescue
            false
          end,
          local_networks: local_networks,
          local_network_actions: LOCAL_NETWORK_ACTIONS,
          local_machine_actions: LOCAL_MACHINE_ACTIONS,
          valid_actions: VALID_ACTIONS,
          enforcement: 'fail_closed'
        )
      end

      # ── Kapsam yönetimi (tarayıcıdan; her değişiklik audit log'a yazılır) ──
      def read_scope_raw
        JSON.parse(File.read(SCOPE_FILE))
      rescue
        {}
      end

      def write_scope_raw(data)
        FileUtils.mkdir_p(File.dirname(SCOPE_FILE))
        tmp = "#{SCOPE_FILE}.tmp.#{Process.pid}"
        File.open(tmp, 'w') { |f| f.write(JSON.pretty_generate(data) + "\n") }
        FileUtils.mv(tmp, SCOPE_FILE, force: true)
        true
      ensure
        FileUtils.rm_f(tmp) if tmp && File.exist?(tmp)
      end

      def valid_target?(value)
        t = value.to_s.strip
        return false if t.empty? || t.length > 253 || t.include?("\n") || t.include?("\r")
        begin
          IPAddr.new(t)
          true
        rescue IPAddr::InvalidAddressError
          t.match?(/\A[a-zA-Z0-9]([a-zA-Z0-9.\-]*[a-zA-Z0-9])?\z/)
        end
      end

      def add_target(target)
        t = target.to_s.strip
        return { ok: false, reason: 'empty_target' } if t.empty?
        return { ok: false, reason: 'invalid_target' } unless valid_target?(t)

        raw = read_scope_raw
        return { ok: false, reason: 'invalid_scope_file' } unless raw.is_a?(Hash)

        targets = Array(raw['targets']).map { |x| x.to_s.strip }.reject(&:empty?)
        unless targets.any? { |x| x.casecmp?(t) }
          targets << t
          raw['targets'] = targets
          return { ok: false, reason: 'write_failed' } unless write_scope_raw(raw)
        end
        audit_action(action: 'scope_target_added', target: t, result: { targets: targets.length })
        { ok: true, targets: targets }
      rescue => e
        { ok: false, reason: 'error', error: e.message[0, 160] }
      end

      def remove_target(target)
        t = target.to_s.strip
        raw = read_scope_raw
        targets = Array(raw['targets']).map(&:to_s).reject(&:empty?)
        before = targets.length
        targets.reject! { |x| x.casecmp?(t) }
        return { ok: false, reason: 'target_not_found' } if targets.length == before

        raw['targets'] = targets
        return { ok: false, reason: 'write_failed' } unless write_scope_raw(raw)
        audit_action(action: 'scope_target_removed', target: t, result: { targets: targets.length })
        { ok: true, targets: targets }
      rescue => e
        { ok: false, reason: 'error', error: e.message[0, 160] }
      end

      def set_actions(actions)
        list = Array(actions).map(&:to_s).reject(&:empty?).uniq
        invalid = list - VALID_ACTIONS
        return { ok: false, reason: 'invalid_actions', invalid: invalid } unless invalid.empty?

        raw = read_scope_raw
        return { ok: false, reason: 'invalid_scope_file' } unless raw.is_a?(Hash)
        raw['allowed_actions'] = list
        return { ok: false, reason: 'write_failed' } unless write_scope_raw(raw)
        audit_action(action: 'scope_actions_updated', target: '*', result: { actions: list })
        { ok: true, actions: list }
      rescue => e
        { ok: false, reason: 'error', error: e.message[0, 160] }
      end

      def audit_tail(limit = 50)
        return [] unless File.file?(AUDIT_FILE)
        n = limit.to_i
        n = 50 unless n.between?(1, 200)
        File.readlines(AUDIT_FILE).last(n).filter_map do |line|
          JSON.parse(line) rescue nil
        end
      rescue
        []
      end
    end
  end
end
