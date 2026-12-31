# lib/network_analyzer/wireless_scan.rb
#
# Wireless Attack — SALT OKUNUR kablosuz tarama.
#
# Deauth, handshake yakalama, PMKID toplama, paket enjeksiyonu veya parola
# denemesi YAPMAZ. Yalnizca isletim sisteminin kablosuz listesini okur ve
# acik/WEP/WPA gibi riskleri siniflandirir.
#
# Windows: netsh wlan show interfaces / networks mode=bssid
# macOS  : airport -s
# Linux  : nmcli dev wifi list

require 'time'
require 'open3'
require_relative 'executable_finder'

module NetworkAnalyzer
  module WirelessScan
    module_function

    def scan
      platform = NetworkAnalyzer::Portable.platform
      raw, source = read_networks(platform)
      return unavailable(platform, source) if raw.nil?

      interfaces = platform == :windows ? parse_interfaces(read_interfaces) : []
      networks = case platform
                 when :windows then parse_netsh_networks(raw)
                 when :macos   then parse_airport(raw)
                 else               parse_nmcli(raw)
                 end

      networks = networks.map { |n| n.merge(risk: risk_of(n)) }
      risks = networks.map { |n| n[:risk] }

      {
        status: 'ok',
        engine: 'wireless_scan_ruby',
        simulated: false,
        read_only: true,
        platform: platform.to_s,
        source: source,
        generated_at: Time.now.utc.iso8601,
        interfaces: interfaces,
        networks: networks,
        summary: {
          networks: networks.length,
          open: networks.count { |n| n[:security].to_s.match?(/open|acik|açık/i) },
          wep: networks.count { |n| n[:security].to_s.match?(/wep/i) },
          wpa: networks.count { |n| n[:security].to_s.match?(/\bwpa\b/i) && !n[:security].to_s.match?(/wpa[23]/i) },
          wpa2: networks.count { |n| n[:security].to_s.match?(/wpa2/i) },
          wpa3: networks.count { |n| n[:security].to_s.match?(/wpa3/i) },
          high_risk: risks.count('high'),
          medium_risk: risks.count('medium')
        },
        note: 'Yalnizca gorunur aglar listelenir; dinleme/saldiri yapilmaz. Sinyal yuzdesi isletim sisteminin bildirdigi degerdir.'
      }
    rescue => e
      unavailable(NetworkAnalyzer::Portable.platform, "#{e.class}: #{e.message}"[0, 200])
    end

    def read_networks(platform)
      case platform
      when :windows
        info = NetworkAnalyzer::ExecutableFinder.probe('netsh')
        return [nil, 'netsh_unavailable'] unless info[:available]
        out, _err, st = Open3.capture3(info[:path], 'wlan', 'show', 'networks', 'mode=bssid')
        return [nil, 'netsh_unavailable'] unless st.success?
        return [out, 'netsh wlan show networks'] unless out.strip.empty?
        [nil, 'netsh_unavailable']
      when :macos
        airport = '/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport'
        info = NetworkAnalyzer::ExecutableFinder.probe_path(airport)
        return [nil, 'airport_unavailable'] unless info[:available]
        out, _err, st = Open3.capture3(info[:path], '-s')
        return [nil, 'airport_unavailable'] unless st.success?
        [out, 'airport -s']
      else
        info = NetworkAnalyzer::ExecutableFinder.probe('nmcli')
        return [nil, 'nmcli_unavailable'] unless info[:available]
        out, _err, st = Open3.capture3(info[:path], '-t', '-f', 'SSID,BSSID,SIGNAL,SECURITY', 'dev', 'wifi', 'list')
        return [nil, 'nmcli_unavailable'] unless st.success?
        [out, 'nmcli dev wifi list']
      end
    rescue
      [nil, 'command_failed']
    end

    def read_interfaces
      info = NetworkAnalyzer::ExecutableFinder.probe('netsh')
      return '' unless info[:available]
      out, _err, st = Open3.capture3(info[:path], 'wlan', 'show', 'interfaces')
      st.success? ? out.to_s : ''
    rescue
      ''
    end

    def unavailable(platform, reason)
      {
        status: 'unavailable', engine: 'wireless_scan_ruby', simulated: false,
        platform: platform.to_s, reason: reason.to_s,
        networks: [], interfaces: [],
        note: 'Kablosuz arayuz veya komut bulunamadi; sahte ag listesi uretilmedi.'
      }
    end

    def parse_interfaces(text)
      blocks = []
      current = nil
      text.each_line do |line|
        stripped = line.strip
        if stripped.match?(/\A(Interface name|Ad)\s*:/i)
          current = {}
          blocks << current
        end
        next unless current
        key, value = split_kv(stripped)
        next unless key
        case key
        when /interface name|\bad\b/i then current[:name] = value
        when /\bstate\b|durum/i then current[:state] = value
        when /\bssid\b/i then current[:ssid] = value
        when /\bbssid\b/i then current[:bssid] = value
        when /signal|sinyal/i then current[:signal] = value
        when /authentication|kimlik/i then current[:security] = value
        when /cipher|sifreleme|şifreleme/i then current[:cipher] = value
        end
      end
      blocks
    end

    def parse_netsh_networks(text)
      networks = []
      current = nil
      text.each_line do |line|
        stripped = line.strip
        if (m = stripped.match(/\ASSID\s+\d+\s*:\s*(.*)\z/i))
          current = { ssid: m[1].to_s.strip, security: nil, cipher: nil, bssids: [] }
          networks << current
          next
        end
        next unless current
        if (m = stripped.match(/\ABSSID\s+\d+\s*:\s*(.*)\z/i))
          current[:bssids] << { bssid: m[1].to_s.strip }
          next
        end
        key, value = split_kv(stripped)
        next unless key
        case key
        when /authentication|kimlik/i then current[:security] = value
        when /encryption|sifreleme|şifreleme/i then current[:cipher] = value
        when /network type|ag turu|ağ türü/i then current[:type] = value
        when /signal|sinyal/i
          current[:bssids].last[:signal] = value if current[:bssids].last
        when /channel|kanal/i
          current[:bssids].last[:channel] = value if current[:bssids].last
        when /radio type|radyo/i
          current[:bssids].last[:radio] = value if current[:bssids].last
        end
      end
      networks
    end

    def parse_airport(text)
      networks = []
      text.each_line do |line|
        next if line.strip.empty? || line.strip.start_with?('SSID')
        # SSID BSSID RSSI CHANNEL HT CC SECURITY
        parts = line.strip.split(/\s+/, 7)
        next if parts.length < 7
        networks << { ssid: parts[0], bssids: [{ bssid: parts[1], signal: parts[2], channel: parts[3] }],
                       security: parts[6], cipher: nil }
      end
      networks
    rescue
      []
    end

    def parse_nmcli(text)
      text.each_line.map do |line|
        parts = line.chomp.split(':')
        next if parts.length < 4
        { ssid: parts[0], bssids: [{ bssid: parts[1], signal: parts[2] }],
          security: parts[3], cipher: nil }
      end.compact
    rescue
      []
    end

    def split_kv(line)
      idx = line.index(':')
      return [nil, nil] unless idx
      [line[0...idx].strip, line[(idx + 1)..].to_s.strip]
    end

    def risk_of(network)
      sec = network[:security].to_s
      return 'high' if sec.match?(/open|acik|açık/i)
      return 'high' if sec.match?(/\bwep\b/i)
      return 'medium' if sec.match?(/\bwpa\b/i) && !sec.match?(/wpa[23]/i)
      return 'low' if sec.match?(/wpa2|wpa3/i)
      'unknown'
    end
  end
end
