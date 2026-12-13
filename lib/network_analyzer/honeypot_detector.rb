# lib/network_analyzer/honeypot_detector.rb
# Honeypot tespiti — yalnızca GERÇEK ağ sondaları.
# Önceki sürümde tüm özel metotlar sabit 0 / [] / false döndürüyordu (sahte).
# Şimdi her gösterge gerçek TCP bağlantısı, gerçek banner ve gerçek ICMP TTL ile
# desteklenir; gözlem yoksa "unavailable" döner, "normal" iddiası üretilmez.

require 'socket'
require 'timeout'
require 'time'
require 'open3'

module NetworkAnalyzer
  class HoneypotDetector
    DEFAULT_PORTS = [21, 22, 80, 445, 1433, 3306, 5432].freeze
    CONNECT_TIMEOUT = 1.5
    READ_TIMEOUT = 1.5

    # Yalnızca yayınlanmış/bilinen honeypot imzaları. Eşleşme gerçek banner
    # üzerinde yapılır; eşleşme yoksa type boş kalır, uydurulmaz.
    KNOWN_SIGNATURES = {
      'cowrie_ssh'  => /SSH-2\.0-OpenSSH_6\.0p1 Debian-4\+deb7u2/i,
      'kippo_ssh'   => /SSH-2\.0-OpenSSH_5\.1p1 Debian-5ubuntu1/i,
      'dionaea_smb' => /Samba 3\.0\.20-Debian/i,
      'conpot_http' => /ConPot/i
    }.freeze

    def initialize(ports: DEFAULT_PORTS, samples: 5)
      @ports = Array(ports).map(&:to_i).select { |p| p.between?(1, 65_535) }.uniq
      @samples = samples.to_i.clamp(1, 20)
    end

    def analyze_target(target)
      t = target.to_s.strip
      return { status: 'error', reason: 'empty_target', simulated: false } if t.empty?

      started = Time.now
      indicators = {
        banner_signature: grab_banners(t),
        timing: analyze_timing(t),
        tcp_stack: analyze_tcp_stack(t)
      }

      matches = indicators[:banner_signature][:matches] || []
      observed = indicators.values.count { |v| v[:observed] }
      score = calculate_score(indicators)
      finished = Time.now

      {
        status: observed.zero? ? 'unavailable' : 'completed',
        target: t,
        is_honeypot: observed.positive? && (!matches.empty? || score >= 0.75),
        probability: score.round(3),
        type: matches.map { |m| m[:name] }.uniq,
        indicators: indicators,
        evidence_count: observed,
        recommendation: recommendation(matches, score, observed),
        simulated: false,
        note: 'Bütün göstergeler gerçek ağ yanıtlarından üretilir; hiç gözlem yoksa unavailable döner.',
        started_at: started.iso8601,
        duration: (finished - started).round(2)
      }
    rescue => e
      {
        status: 'error', reason: e.class.to_s,
        error: safe_text(e.message, 200), simulated: false
      }
    end

    private

    # Windows'ta socket hata mesajları IBM857 gelebilir; JSON üretimi patlamasın.
    def safe_text(value, max = 200)
      s = value.to_s.dup
      begin
        s = s.encode(Encoding::UTF_8, invalid: :replace, undef: :replace, replace: '?')
      rescue
        s = s.force_encoding(Encoding::UTF_8).scrub('?')
      end
      s[0, max]
    end

    private

    # Gerçek TCP bağlantısı + gerçek banner okuma.
    def grab_banners(target)
      probes = []
      matches = []
      mutex = Mutex.new
      threads = @ports.map do |port|
        Thread.new do
          sock = nil
          begin
            sock = Socket.tcp(target, port, connect_timeout: CONNECT_TIMEOUT)
            payload = port == 80 ? "GET / HTTP/1.0\r\nHost: #{target}\r\n\r\n" : nil
            sock.write(payload) if payload
            # Windows'ta Timeout.timeout bloklanan socket okumasını kesmez;
            # gerçek bekleme süresini IO.select ile sınırla.
            banner = IO.select([sock], nil, nil, READ_TIMEOUT) ? sock.readpartial(512) : ''
            clean = banner.to_s.gsub(/[^\x20-\x7E\r\n]/, ' ').strip[0, 200]
            found = KNOWN_SIGNATURES.filter_map { |name, regex| { name: name, port: port, banner: clean } if clean.match?(regex) }
            mutex.synchronize do
              probes << { port: port, observed: true, banner: clean }
              matches.concat(found)
            end
          rescue => e
            mutex.synchronize { probes << { port: port, observed: false, reason: e.class.to_s } }
          ensure
            begin; sock&.close; rescue; end
          end
        end
      end
      threads.each(&:join)
      probes.sort_by! { |p| p[:port] }
      { observed: probes.any? { |p| p[:observed] }, probes: probes, matches: matches }
    end

    # Gerçek TCP connect RTT örnekleri. Çok düşük varyans zayıf bir emülasyon
    # göstergesidir; tek başına honeypot iddiası oluşturmaz.
    def analyze_timing(target)
      port = @ports.first || 22
      samples = []
      @samples.times do
        t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        begin
          Socket.tcp(target, port, connect_timeout: CONNECT_TIMEOUT) { |_s| }
          samples << ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) * 1000).round(2)
        rescue
          next
        end
      end
      return { observed: false, reason: 'no_successful_connection', samples: [] } if samples.empty?

      mean = samples.sum / samples.length.to_f
      variance = samples.sum { |x| (x - mean)**2 } / samples.length.to_f
      stddev = Math.sqrt(variance)
      {
        observed: true,
        port: port,
        samples_ms: samples,
        mean_ms: mean.round(2),
        stddev_ms: stddev.round(3),
        suspicious: samples.length >= 3 && stddev < 0.05,
        note: 'Düşük varyans zayıf göstergedir; tek başına karar verdirmez.'
      }
    end

    # Gerçek ICMP yanıtından TTL okunur. Komut yoksa/engellenirse observed:false.
    def analyze_tcp_stack(target)
      cmd = if Gem.win_platform?
              ['ping', '-n', '1', '-w', '1000', target]
            else
              ['ping', '-c', '1', '-W', '1', target]
            end
      out, status = Open3.capture2(*cmd)
      return { observed: false, reason: 'ping_unavailable' } unless status.success?

      ttl = out[/TTL[=:\s]*(\d{1,3})/i, 1]&.to_i
      return { observed: false, reason: 'ttl_not_in_response' } unless ttl

      {
        observed: true,
        ttl: ttl,
        suspicious: !(ttl.between?(45, 70) || ttl.between?(110, 135) || ttl.between?(240, 255)),
        note: 'TTL yalnızca gerçek ICMP yanıtından okundu; tek başına honeypot kanıtı değildir.'
      }
    end

    def calculate_score(indicators)
      return 0.0 unless indicators.values.any? { |v| v[:observed] }

      score = 0.0
      score += 0.90 if (indicators[:banner_signature][:matches] || []).any?
      score += 0.15 if indicators[:timing][:suspicious] == true
      score += 0.10 if indicators[:tcp_stack][:suspicious] == true
      [score, 1.0].min
    end

    def recommendation(matches, score, observed)
      return 'Hedefe ulaşılamadı; honeypot değerlendirmesi yapılamadı.' if observed.zero?
      return "Gerçek banner imzası eşleşti: #{matches.map { |m| m[:name] }.uniq.join(', ')}" unless matches.empty?
      return 'Birden fazla gerçek gösterge birleşti; hedefe karşı dikkatli ilerleyin.' if score >= 0.75

      'Bilinen honeypot banner imzası görülmedi (yalnızca gözlenen portlarda).'
    end
  end
end
