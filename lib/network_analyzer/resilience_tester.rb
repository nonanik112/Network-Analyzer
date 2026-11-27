# lib/network_analyzer/resilience_tester.rb
# Felaket kurtarma (DR) ve dayanıklılık testi motoru.
# Yıkıcı değildir: yalnızca ölçer, doğrular ve kanıt kaydeder.
# Tüm işlemler yetkili kapsamda ve iptal edilebilir olmalıdır (çağıran denetler).

require 'net/http'
require 'openssl'
require 'digest'
require 'timeout'
require 'json'
require 'time'
require 'securerandom'

module NetworkAnalyzer
  module ResilienceTester
    class << self
      # Gerçek TCP + HTTP sağlık kontrolü. Yanıt gövdesinin SHA256'sı kanıttır.
      def health_probe(target, port: 80, path: '/', ssl: false, timeout: 2)
        t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        out = {
          target: target.to_s, port: port.to_i, path: path.to_s, ssl: !!ssl,
          reachable: false, status: nil, body_sha256: nil,
          timestamp: Time.now.utc.iso8601
        }
        begin
          Timeout.timeout(timeout) do
            http = Net::HTTP.new(target.to_s, port.to_i)
            http.use_ssl = !!ssl
            http.verify_mode = OpenSSL::SSL::VERIFY_NONE
            http.open_timeout = timeout
            http.read_timeout = timeout
            res = http.start { |h| h.request(Net::HTTP::Get.new(path.to_s)) }
            out[:status] = res.code.to_i
            out[:body_sha256] = Digest::SHA256.hexdigest(res.body.to_s)
            out[:reachable] = res.code.to_i < 500
          end
        rescue => e
          out[:error] = e.message.to_s[0, 180]
        end
        out[:latency_ms] = ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0) * 1000).round(1)
        out
      end

      # Yedek bütünlük doğrulaması — gerçek dosya boyutu + SHA256 karşılaştırması.
      # Geri yükleme yapılmaz; yalnızca doğrulanır.
      def verify_backup(source:, backup:)
        out = {
          source: source.to_s, backup: backup.to_s,
          verified: false, timestamp: Time.now.utc.iso8601
        }
        [source.to_s, backup.to_s].each do |p|
          next unless p.empty? || !File.file?(p)
          return out.merge(error: "dosya bulunamadı: #{p}")
        end
        out[:source_size]  = File.size(source.to_s)
        out[:backup_size]  = File.size(backup.to_s)
        out[:source_sha256] = Digest::SHA256.file(source.to_s).hexdigest
        out[:backup_sha256] = Digest::SHA256.file(backup.to_s).hexdigest
        out[:match] = out[:source_sha256] == out[:backup_sha256]
        out[:verified] = true
        out[:note] = out[:match] ? 'Yedek kaynakla birebir aynı.' : 'Yedek kaynaktan farklı — güncel olabilir veya bozulmuş olabilir.'
        out
      rescue => e
        out.merge(error: e.message.to_s[0, 180])
      end

      # Failover ölçümü: birincil ve yedek uç noktayı gerçekten yoklar,
      # kesinti anını ve yedeğin devralma anını kaydeder, RTO hesaplar.
      # Hiçbir servisi durdurmaz — ekip durdurduğunda ölçüm yapar.
      def failover_drill(primary:, backup:, interval: 1.0, duration: 30,
                         cancelled: nil, on_event: nil)
        t0 = Time.now
        timeline = []
        down_at = nil
        up_at = nil
        recovered_at = nil

        loop do
          break if cancelled&.call
          break if Time.now - t0 >= duration.to_f

          stamp = Time.now
          p = health_probe(primary['host'] || primary[:host], port: primary['port'] || primary[:port] || 80,
                           path: primary['path'] || primary[:path] || '/',
                           ssl: primary['ssl'] || primary[:ssl] || false, timeout: 2)
          b = health_probe(backup['host'] || backup[:host], port: backup['port'] || backup[:port] || 80,
                           path: backup['path'] || backup[:path] || '/',
                           ssl: backup['ssl'] || backup[:ssl] || false, timeout: 2)
          ev = {
            at: stamp.utc.iso8601,
            primary_up: p[:reachable], primary_status: p[:status], primary_ms: p[:latency_ms],
            backup_up: b[:reachable], backup_status: b[:status], backup_ms: b[:latency_ms]
          }
          timeline << ev
          on_event&.call({ type: 'sample', sample: ev })

          if !p[:reachable] && down_at.nil?
            down_at = stamp
            on_event&.call({ type: 'primary_down', at: down_at.utc.iso8601 })
          end
          if down_at && b[:reachable] && up_at.nil?
            up_at = stamp
            on_event&.call({ type: 'backup_up', at: up_at.utc.iso8601 })
          end
          if down_at && p[:reachable] && recovered_at.nil?
            recovered_at = stamp
            on_event&.call({ type: 'primary_recovered', at: recovered_at.utc.iso8601 })
            break
          end
          sleep_cancelable(interval.to_f, cancelled)
        end

        cancelled_flag = !!cancelled&.call
        {
          status: cancelled_flag ? 'cancelled' : 'completed',
          primary: primary, backup: backup,
          timeline: timeline,
          primary_down_at: down_at&.utc&.iso8601,
          backup_up_at: up_at&.utc&.iso8601,
          primary_recovered_at: recovered_at&.utc&.iso8601,
          rto_seconds: (down_at && up_at ? (up_at - down_at).round(3) : nil),
          measured: !!(down_at && up_at),
          note: (down_at && up_at) ? 'Gerçek kesinti/devralma anlarından hesaplanan RTO.' : 'Kesinti gözlemlenmedi; RTO hesaplanamadı. Uydurma süre üretilmez.',
          duration_requested: duration.to_f
        }
      rescue => e
        { status: 'error', error: e.message.to_s[0, 180] }
      end

      # Tespit/alert süresi ölçümü: hedefe zararsız işaretçi isteği gönderir,
      # savunma tarafının bunu ne kadar sürede gördüğünü gerçekten ölçer.
      def detection_drill(target:, port: 80, path: '/', ssl: false,
                          check_url: nil, marker: nil, interval: 1.0, duration: 30,
                          cancelled: nil, on_event: nil)
        marker ||= "NETANALYZER-DRILL-#{SecureRandom.hex(4)}"
        sent_at = nil
        begin
          Timeout.timeout(3) do
            http = Net::HTTP.new(target.to_s, port.to_i)
            http.use_ssl = !!ssl
            http.verify_mode = OpenSSL::SSL::VERIFY_NONE
            http.open_timeout = 2; http.read_timeout = 2
            req = Net::HTTP::Get.new(path.to_s)
            req['X-NetAnalyzer-Drill'] = marker
            http.start { |h| h.request(req) }
            sent_at = Time.now
          end
        rescue => e
          return { status: 'error', error: "işaretçi gönderilemedi: #{e.message.to_s[0, 140]}" }
        end

        detected_at = nil
        t0 = Time.now
        loop do
          break if cancelled&.call
          break if Time.now - t0 >= duration.to_f
          if check_url.to_s.empty?
            break
          end
          begin
            Timeout.timeout(2) do
              uri = URI(check_url)
              r = Net::HTTP.get_response(uri)
              detected_at = Time.now if r.body.to_s.include?(marker)
            end
          rescue
            # algılayıcı henüz yanıt vermiyor
          end
          on_event&.call({ type: 'detection_sample', detected: !detected_at.nil? })
          break if detected_at
          sleep_cancelable(interval.to_f, cancelled)
        end

        {
          status: cancelled&.call ? 'cancelled' : 'completed',
          marker: marker, target: target.to_s, check_url: check_url.to_s,
          sent_at: sent_at&.utc&.iso8601,
          detected_at: detected_at&.utc&.iso8601,
          detection_seconds: (sent_at && detected_at ? (detected_at - sent_at).round(3) : nil),
          detected: !detected_at.nil?,
          note: detected_at ? 'İşaretçi savunma tarafında gerçekten görüldü.' : 'İşaretçi tespit edilmedi; örnek alert süresi üretilmez.',
          verified: !detected_at.nil?
        }
      rescue => e
        { status: 'error', error: e.message.to_s[0, 180] }
      end

      private

      def sleep_cancelable(seconds, cancelled)
        steps = [(seconds.to_f / 0.1).ceil, 1].max
        steps.times do
          break if cancelled&.call
          sleep 0.1
        end
      end
    end
  end
end
