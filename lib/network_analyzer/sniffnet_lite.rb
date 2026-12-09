# lib/network_analyzer/sniffnet_lite.rb
#
# Sniffnet benzeri SALT OKUNUR yerel trafik ozeti.
#
# Sniffnet (https://github.com/GyulyVGC/sniffnet, MIT/Apache-2.0) bir masaustu
# ag izleme uygulamasidir. Burada yalnizca islevinin Ruby karsiligi bulunur:
#   - yerel arayuzler
#   - aktif TCP/UDP baglantilari ve dinleyen portlar
#   - uzak konusmalar (top talkers)
#   - protokol dagilimi
#   - yakalama / bant genisligi durumu (STATE'ten)
#
# Kisitlar:
#   - Disariya istek atilmaz, paket enjeksiyonu yapilmaz.
#   - Veri yoksa alan bos/`unavailable` doner; sahte trafik uretilmez.
#   - Komutlar sabit argumanlarla calistirilir; kullanici girdisi kabuga gitmez.

require 'socket'
require 'time'

module NetworkAnalyzer
  module SniffnetLite
    module_function

    MAX_CONNECTIONS = 500

    ADMIN_PORTS = [22, 23, 135, 139, 445, 3389, 5900, 5901, 5985, 5986].freeze

    def overview(state = {}, interfaces: nil)
      conns = connections
      established = conns.select { |c| c[:state] == 'ESTABLISHED' }
      listening   = conns.select { |c| c[:state] == 'LISTEN' }
      udp         = conns.select { |c| c[:proto] == 'UDP' }

      remote_counts = Hash.new(0)
      remote_ports  = Hash.new(0)
      established.each do |c|
        host = host_of(c[:remote])
        next if host.empty?
        remote_counts[host] += 1
        remote_ports[port_of(c[:remote])] += 1
      end

      {
        status: 'ok',
        engine: 'sniffnet_lite_ruby',
        simulated: false,
        read_only: true,
        generated_at: Time.now.utc.iso8601,
        capture: capture_status(state),
        interfaces: Array(interfaces),
        summary: {
          connections: conns.length,
          established: established.length,
          listening: listening.length,
          udp: udp.length,
          unique_remote_hosts: remote_counts.length,
          listening_ports: listening.map { |c| port_of(c[:local]) }.uniq.sort,
          exposed_admin_ports: listening.map { |c| port_of(c[:local]) }.uniq.select { |p| ADMIN_PORTS.include?(p) }.sort
        },
        protocols: protocol_distribution(state, conns),
        top_remote: remote_counts.sort_by { |(_h, n)| -n }.first(15).map do |host, count|
          { host: host, connections: count }
        end,
        top_remote_ports: remote_ports.sort_by { |(_p, n)| -n }.first(10).map do |port, count|
          { port: port, connections: count }
        end,
        connections: conns.first(MAX_CONNECTIONS),
        bandwidth: bandwidth_history(state),
        note: 'Yalnizca yerel isletim sistemi baglanti tablosu ve mevcut STATE okunur; ' \
              'paket yakalama baslatilmadiysa canli paket sayaci bos kalir.'
      }
    rescue => e
      {
        status: 'error', engine: 'sniffnet_lite_ruby', simulated: false,
        error: e.class.to_s, message: e.message.to_s[0, 240], generated_at: Time.now.utc.iso8601
      }
    end

    def capture_status(state)
      {
        capturing: state[:capturing] == true,
        backend: state[:capture_backend],
        interface: state[:capture_interface] || state[:interface],
        filter: state[:capture_filter],
        started_at: state[:capture_started],
        packets_total: state[:packets_total].to_i,
        captured_buffer: Array(state[:captured_packets]).length,
        error: state[:capture_error]
      }
    end

    def protocol_distribution(state, conns)
      stats = state[:proto_stats]
      if stats.is_a?(Hash) && !stats.empty?
        total = stats.values.map(&:to_i).sum
        return stats.map { |k, v| { proto: k.to_s, count: v.to_i, percent: total.positive? ? ((v.to_i * 100.0) / total).round(1) : 0.0 } }
                    .sort_by { |r| -r[:count] }
      end
      counts = Hash.new(0)
      conns.each { |c| counts[c[:proto]] += 1 }
      total = counts.values.sum
      counts.map { |k, v| { proto: k, count: v, percent: total.positive? ? ((v * 100.0) / total).round(1) : 0.0 } }
            .sort_by { |r| -r[:count] }
    end

    def bandwidth_history(state)
      bw = state[:bandwidth]
      history = bw.is_a?(Hash) ? bw[:history] : nil
      Array(history).last(40)
    rescue
      []
    end

    # ---------------------------------------------------------------- sources
    def connections
      case NetworkAnalyzer::Portable.platform
      when :windows then parse_netstat(`netstat -ano 2>nul`.to_s)
      else
        ss = `ss -tunap 2>/dev/null`.to_s
        return parse_ss(ss) unless ss.strip.empty?
        parse_netstat(`netstat -an 2>/dev/null`.to_s)
      end
    rescue
      []
    end

    def parse_netstat(text)
      rows = []
      text.each_line do |line|
        parts = line.split
        next if parts.length < 4
        proto = parts[0].to_s.upcase
        next unless %w[TCP UDP].include?(proto)

        local = parts[1].to_s
        remote = parts[2].to_s
        state = if proto == 'UDP'
                  'UDP'
                elsif parts.length >= 5 && parts[3].to_s.match?(/\A[A-Z_]+\z/)
                  normalize_state(parts[3])
                else
                  'UNKNOWN'
                end
        pid = parts.last.to_s.match?(/\A\d+\z/) ? parts.last.to_i : nil
        rows << { proto: proto, local: local, remote: remote, state: state, pid: pid }
      end
      rows
    end

    def parse_ss(text)
      rows = []
      text.each_line do |line|
        parts = line.split
        next if parts.length < 5
        proto = parts[0].to_s.downcase
        next unless %w[tcp tcp6 udp udp6].include?(proto)

        state = normalize_state(parts[1])
        # ss ciktisinda adresler "127.0.0.1:4599" veya "[::]:80" seklindedir.
        local = parts[4].to_s
        remote = parts[5].to_s
        pid = parts.join(' ')[/pid=(\d+)/, 1]&.to_i
        rows << { proto: proto.start_with?('tcp') ? 'TCP' : 'UDP', local: local, remote: remote,
                  state: state, pid: pid }
      end
      rows
    rescue
      []
    end

    def normalize_state(value)
      case value.to_s.upcase
      when 'LISTEN', 'LISTENING' then 'LISTEN'
      when 'ESTAB', 'ESTABLISHED' then 'ESTABLISHED'
      when 'TIME-WAIT', 'TIME_WAIT' then 'TIME_WAIT'
      when 'CLOSE-WAIT', 'CLOSE_WAIT' then 'CLOSE_WAIT'
      when 'SYN-SENT', 'SYN_SENT' then 'SYN_SENT'
      else value.to_s.upcase
      end
    end

    def host_of(address)
      value = address.to_s
      value = value.sub(/\A\[/, '').sub(/\]\z/, '')
      return '' if value.empty? || value == '*:*' || value == '0.0.0.0:0' || value == '[::]:0'
      if value.count(':') > 1
        value.sub(/:\d+\z/, '')
      else
        value.sub(/:\d+\z/, '')
      end
    rescue
      ''
    end

    def port_of(address)
      value = address.to_s
      m = value.match(/:(\d+)\z/)
      m ? m[1].to_i : nil
    rescue
      nil
    end
  end
end
