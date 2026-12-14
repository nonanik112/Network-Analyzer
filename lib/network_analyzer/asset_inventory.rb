module NetworkAnalyzer
  # Assets / Asset Inventory için salt-okunur birleştirici.
  # Yalnızca dashboard STATE içindeki GERÇEK gözlemleri birleştirir.
  # Tahmini etiketler (device_type) kanıt olarak değil, "label" olarak taşınır.
  module AssetInventory
    NAP_ALIASES = {
      'nmap_xml' => 'Gerçek nmap XML çıktısı',
      'arp_or_ping_discovery' => 'Gerçek ARP tablosu / ICMP yanıtı',
      'builtin_tcp_connect' => 'Gerçek TCP connect yanıtı',
      'vuln_scanner' => 'Gerçek VulnScanner servis yanıtı',
      'nessus_local_scan' => 'Yerel Nessus-like tarama çıktısı',
      'remote_scan' => 'Gerçek uzak tarama oturumu'
    }.freeze

    def self.sources
      NAP_ALIASES.map { |id, desc| { id: id, description: desc } }
    end

    def self.status
      {
        local_inventory: true,
        nessus_api: false,
        simulated: false,
        sources: sources,
        notes: [
          'MAC/vendor yalnızca ARP veya nmap XML kaynaklıysa gösterilir.',
          'device_type/owner gibi alanlar sezgisel etikettir; kanıt olarak sunulmaz.',
          'VulnScanner OS tahmini güven yüzdeleri bu envantere alınmaz; nmap -O veya TTL ipucu ayrı kaynak olarak etiketlenir.',
          'Trafik sayaçları yalnızca gerçek paket yakalama varsa dolu olur.'
        ]
      }
    end

    def self.blank_asset(ip)
      {
        ip: ip, sources: [], evidence: [], hostname: nil, mac: nil, vendor: nil,
        label: nil, label_note: nil, status: 'observed', os: nil,
        open_ports: [], traffic: nil, last_seen: nil
      }
    end

    def self.add_asset(index, ip, source:, hostname: nil, mac: nil, vendor: nil,
                       label: nil, os: nil, open_ports: [], status: nil,
                       last_seen: nil, evidence: nil)
      ip = ip.to_s.strip
      return nil if ip.empty?

      asset = (index[ip] ||= blank_asset(ip))
      asset[:sources] << source.to_s unless asset[:sources].include?(source.to_s)
      tag = evidence.to_s.empty? ? source.to_s : evidence.to_s
      asset[:evidence] << tag unless asset[:evidence].include?(tag)

      asset[:hostname] ||= hostname.to_s unless hostname.to_s.empty?
      asset[:mac] ||= mac.to_s unless mac.to_s.empty?
      asset[:vendor] ||= vendor.to_s unless vendor.to_s.empty?
      if label && asset[:label].nil?
        asset[:label] = label.to_s
        asset[:label_note] = 'Sezgisel etiket (MAC/hostname kuralı); doğrulanmış kimlik değildir.'
      end
      if os && asset[:os].nil?
        asset[:os] = {
          name: os[:name].to_s,
          source: os[:source].to_s,
          confidence: os[:confidence]
        }
      end

      Array(open_ports).each do |p|
        entry = {
          port: p[:port].to_i,
          service: p[:service].to_s,
          state: p[:state].to_s.empty? ? 'open' : p[:state].to_s,
          version: p[:version].to_s,
          source: p[:source].to_s.empty? ? source.to_s : p[:source].to_s
        }
        next unless entry[:port].between?(1, 65_535)
        unless asset[:open_ports].any? { |x| x[:port] == entry[:port] }
          entry[:sources] = [entry[:source]]
          asset[:open_ports] << entry
        end
      end

      asset[:status] = status.to_s unless status.to_s.empty?
      asset[:last_seen] ||= last_seen.to_s unless last_seen.to_s.empty?
      asset
    end

    def self.ports_from_scan(entries, source)
      Array(entries).map do |p|
        { port: p[:port], service: p[:service], state: p[:state],
          version: p[:version], source: source }
      end
    end

    def self.nmap_address_info(host)
      # Dashboard nmap sonuçlarında hosts bazen doğrudan IP string'i olur.
      return { ip: host.to_s, mac: nil, vendor: nil, hostname: nil } unless host.is_a?(Hash)
      addresses = Array(host[:addresses])
      ipv4 = addresses.find { |a| a[:type].to_s == 'ipv4' }
      mac = addresses.find { |a| a[:type].to_s == 'mac' }
      {
        ip: ipv4 ? ipv4[:address] : nil,
        mac: mac ? mac[:address] : nil,
        vendor: mac && !mac[:vendor].to_s.empty? && mac[:vendor].to_s != 'Unknown' ? mac[:vendor] : nil,
        hostname: Array(host[:hostnames]).map { |h| h[:name].to_s }.reject(&:empty?).first
      }
    end

    def self.snapshot(state)
      index = {}

      # 1) ARP / ICMP üzerinden gerçek cihaz keşfi
      Array(state[:hosts]).each do |_ip, dev|
        next unless dev.is_a?(Hash)
        add_asset(index, dev[:ip], source: 'arp_or_ping_discovery',
                  hostname: dev[:hostname], mac: dev[:mac], vendor: dev[:vendor],
                  label: dev[:device_type], status: dev[:status],
                  last_seen: dev[:last_seen], evidence: dev[:type].to_s)
      end

      # 2) Gerçek nmap XML sonuçları
      (state[:nmap_results] || {}).each_value do |r|
        next unless r.is_a?(Hash)
        next if %w[running cancelled].include?(r[:status].to_s)

        hd = r[:host_discovery] || {}
        ip = hd[:target].to_s.empty? ? r[:target] : hd[:target]
        os = hd[:os] || r[:os_guess]
        os = { name: os[:name] || os.to_s, source: 'nmap_xml', confidence: os[:accuracy] } if os
        add_asset(index, ip, source: 'nmap_xml',
                  hostname: hd[:hostname], mac: hd[:mac], vendor: hd[:vendor],
                  os: os, last_seen: r[:start_time],
                  evidence: "nmap_xml:#{r[:scan_type]}",
                  open_ports: ports_from_scan(r[:open_ports], 'nmap_xml'))

        Array(r[:hosts]).each do |host|
          info = nmap_address_info(host)
          next if info[:ip].to_s.empty?
          add_asset(index, info[:ip], source: 'nmap_xml',
                    hostname: info[:hostname], mac: info[:mac], vendor: info[:vendor],
                    last_seen: r[:start_time],
                    evidence: "nmap_xml_host:#{r[:scan_type]}")
        end
      end

      # 3) VulnScanner gerçek servis/host yanıtları
      (state[:vuln_results] || {}).each_value do |r|
        next unless r.is_a?(Hash)
        next if %w[running cancelled].include?(r[:status].to_s)
        ip = (r[:target] || r[:target_ip]).to_s
        add_asset(index, ip, source: 'vuln_scanner',
                  hostname: (r[:host] || {})[:hostname],
                  last_seen: r[:scan_time],
                  open_ports: ports_from_scan(r[:services], 'vuln_scanner'))
      end

      # 4) Gerçek TCP connect port taraması
      (state[:portscan_results] || {}).each_value do |r|
        next unless r.is_a?(Hash)
        next if %w[running cancelled].include?(r[:status].to_s)
        add_asset(index, r[:target], source: 'builtin_tcp_connect',
                  last_seen: r[:start_time],
                  open_ports: ports_from_scan(r[:open_ports], 'builtin_tcp_connect'))
      end

      # 5) Yerel Nessus-like taramaları
      (state[:nessus_tasks] || {}).each_value do |r|
        next unless r.is_a?(Hash)
        next if %w[running cancelled error].include?(r[:status].to_s)
        discovery = r[:discovery] || {}
        src = "nessus:#{discovery[:source] || 'unknown'}"
        add_asset(index, r[:target], source: 'nessus_local_scan',
                  os: discovery[:os], last_seen: r[:started_at],
                  evidence: src,
                  open_ports: ports_from_scan(discovery[:open_ports], src))
      end

      # 6) Gerçek uzak tarama oturumları
      (state[:remote_sessions] || {}).each_value do |r|
        next unless r.is_a?(Hash)
        next if r[:status].to_s == 'scanning'
        ports = Array(r[:services]).map do |s|
          { port: s[:port], service: 'banner', state: 'open', source: 'remote_scan' }
        end
        ports += Array(r[:open_ports]).map { |p| { port: p, state: 'open', source: 'remote_scan' } }
        add_asset(index, r[:target], source: 'remote_scan',
                  last_seen: r[:completed_at] || r[:started_at],
                  open_ports: ports)
      end

      # 7) Gerçek trafik sayaçları — yalnızca mevcut varlığa eklenir.
      (state[:device_usage] || {}).each do |ip, usage|
        next unless usage.is_a?(Hash)
        asset = index[ip.to_s.strip]
        next unless asset
        asset[:traffic] = {
          in_bytes: usage[:in].to_i,
          out_bytes: usage[:out].to_i,
          packets: usage[:packets].to_i,
          last_seen: usage[:last_seen].to_s
        }
      end

      assets = index.values.sort_by { |a| a[:ip].to_s.split('.').map(&:to_i) }
      {
        generated_at: Time.now.iso8601,
        total: assets.length,
        counts: {
          with_mac: assets.count { |a| !a[:mac].to_s.empty? },
          with_hostname: assets.count { |a| !a[:hostname].to_s.empty? },
          with_os: assets.count { |a| !a[:os].nil? },
          total_open_ports: assets.sum { |a| a[:open_ports].length }
        },
        network: state[:current_network],
        interface: state[:interface],
        assets: assets,
        simulated: false,
        source: 'local_asset_inventory'
      }
    end
  end
end
