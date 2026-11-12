# lib/network_analyzer/bandwidth.rb
require 'net/http'
require 'uri'
require 'timeout'
require 'securerandom'

module NetworkAnalyzer
  class Bandwidth
    TEST_FILES = [
      'https://speed.hetzner.de/10MB.bin',
      'https://speedtest.tele2.net/10MB.zip',
      'http://cachefly.cachefly.net/10mb.test'
    ].freeze

    PING_TARGETS = ['1.1.1.1', '8.8.8.8', '8.8.4.4', '208.67.222.222'].freeze

    def self.test(options = {})
      new(options).run_all
    end

    def initialize(options = {})
      @parallel = options[:parallel] || 3
      @duration = options[:duration] || 8
    end

    def run_all
      latency_result  = test_latency
      jitter_result   = test_jitter
      loss_result     = test_packet_loss
      download_result = test_download
      mtu_result      = test_mtu
      score           = quality_score(latency_result, jitter_result, loss_result, download_result)

      display_results(download_result, latency_result, jitter_result, loss_result, mtu_result, score)

      {
        download:      download_result,
        latency:       latency_result,
        jitter:        jitter_result,
        packet_loss:   loss_result,
        mtu:           mtu_result,
        quality_score: score
      }
    end

    def test_download
      results = []
      threads = []
      mutex   = Mutex.new

      @parallel.times do
        threads << Thread.new do
          result = download_timed(TEST_FILES.sample, @duration)
          mutex.synchronize { results << result } if result
        end
      end
      threads.each { |t| t.join(@duration + 10) }

      return { error: 'All download tests failed', speed_mbps: 0 } if results.empty?

      speeds = results.map { |r| r[:speed_mbps] }
      avg    = (speeds.sum / speeds.size).round(2)
      {
        speed_mbps:  avg,
        max_mbps:    speeds.max.round(2),
        tests_run:   results.size,
        total_bytes: results.sum { |r| r[:bytes] },
        grade:       grade_speed(avg)
      }
    end

    def test_latency
      samples = []
      PING_TARGETS.each do |target|
        5.times do
          ms = ping_ms(target)
          samples << ms if ms
        end
      end
      return { error: 'All pings failed' } if samples.empty?
      avg = samples.sum / samples.size
      { avg_ms: avg.round(2), min_ms: samples.min.round(2),
        max_ms: samples.max.round(2), samples: samples.size,
        grade: grade_latency(avg) }
    end

    def test_jitter
      samples = []
      30.times do
        ms = ping_ms('8.8.8.8')
        samples << ms if ms
        sleep 0.1
      end
      return { jitter_ms: 0, grade: :unknown } if samples.size < 2
      diffs  = samples.each_cons(2).map { |a, b| (a - b).abs }
      jitter = (diffs.sum / diffs.size).round(2)
      { jitter_ms: jitter, samples: samples.size, grade: grade_jitter(jitter) }
    end

    def test_packet_loss
      sent = 50; received = 0
      sent.times { received += 1 if ping_ms('8.8.8.8', timeout: 1); sleep 0.05 }
      lost    = sent - received
      percent = (lost.to_f / sent * 100).round(2)
      { sent: sent, received: received, lost: lost,
        loss_percent: percent, grade: grade_packet_loss(percent) }
    end

    def test_mtu
      low, high, optimal = 576, 1500, 1500
      while low <= high
        mid = (low + high) / 2
        if ping_with_size('8.8.8.8', mid)
          optimal = mid; low = mid + 1
        else
          high = mid - 1
        end
      end
      current = get_interface_mtu
      { optimal_mtu: optimal, current_mtu: current,
        status: optimal >= 1480 ? :ok : :fragmentation_detected }
    end

    private

    def download_timed(url, duration)
      uri     = URI(url)
      bytes   = 0
      started = Time.now

      http              = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl      = uri.scheme == 'https'
      http.open_timeout = 5
      http.read_timeout = duration + 5

      http.request(Net::HTTP::Get.new(uri)) do |response|
        response.read_body do |chunk|
          bytes += chunk.bytesize
          break if (Time.now - started) >= duration
        end
      end

      elapsed   = [Time.now - started, 0.1].max
      speed_bps = (bytes * 8.0) / elapsed
      { bytes: bytes, elapsed: elapsed.round(2),
        speed_mbps: (speed_bps / 1_000_000).round(2) }
    rescue
      nil
    end

    def ping_ms(target, timeout: 2)
      cmd = case RUBY_PLATFORM
            when /darwin/, /linux/
              "ping -c 1 -W #{timeout} #{target} 2>/dev/null"
            when /win32|mingw/
              "ping -n 1 -w #{timeout * 1000} #{target} 2>nul"
            end
      out = `#{cmd}`
      (out[/time[=<]([\d.]+)\s*ms/i, 1] || out[/=(\d+)ms/, 1])&.to_f
    end

    def ping_with_size(target, size)
      data = [size - 28, 0].max
      cmd  = case RUBY_PLATFORM
             when /linux/   then "ping -c 1 -M do -s #{data} #{target} 2>/dev/null"
             when /darwin/  then "ping -c 1 -D -s #{data} #{target} 2>/dev/null"
             when /win32|mingw/ then "ping -n 1 -f -l #{data} #{target} 2>nul"
             end
      system("#{cmd} > /dev/null 2>&1")
    end

    def get_interface_mtu
      case RUBY_PLATFORM
      when /linux/  then `ip link show 2>/dev/null | grep mtu | head -1`[/mtu (\d+)/i, 1]&.to_i || 1500
      when /darwin/ then `ifconfig en0 2>/dev/null`[/mtu (\d+)/i, 1]&.to_i || 1500
      else 1500
      end
    end

    def quality_score(lat, jit, loss, dl)
      score = 100
      score -= 10 if lat[:avg_ms].to_f  > 50
      score -= 20 if lat[:avg_ms].to_f  > 100
      score -= 10 if jit[:jitter_ms].to_f > 10
      score -= 20 if jit[:jitter_ms].to_f > 30
      score -= 20 if loss[:loss_percent].to_f > 1
      score -= 40 if loss[:loss_percent].to_f > 5
      score -= 10 if dl[:speed_mbps].to_f < 10
      score -= 20 if dl[:speed_mbps].to_f < 1
      s = [[score, 0].max, 100].min
      { score: s, grade: s >= 90 ? 'A' : s >= 75 ? 'B' : s >= 60 ? 'C' : s >= 40 ? 'D' : 'F' }
    end

    def grade_speed(mbps)
      mbps >= 50 ? :excellent : mbps >= 10 ? :good : mbps >= 1 ? :fair : :poor
    end

    def grade_latency(ms)
      ms < 20 ? :excellent : ms < 50 ? :good : ms < 100 ? :fair : :poor
    end

    def grade_jitter(ms)
      ms < 5 ? :excellent : ms < 15 ? :good : ms < 30 ? :fair : :poor
    end

    def grade_packet_loss(pct)
      pct == 0 ? :excellent : pct < 1 ? :good : pct < 5 ? :fair : :poor
    end

    def display_results(dl, lat, jit, loss, mtu, score)
      gc = ->(g) { { excellent: :green, good: :green, fair: :yellow, poor: :red }[g] || :white }
      puts "\n  📊 Bandwidth Results".colorize(:cyan).bold
      puts "  " + "─" * 48
      printf "  %-22s %s Mbps (%s)\n", "Download:",
             dl[:speed_mbps].to_s.colorize(gc.call(dl[:grade])), dl[:grade]
      printf "  %-22s %s ms  (min:%s max:%s)\n", "Latency:",
             lat[:avg_ms].to_s.colorize(gc.call(lat[:grade])),
             lat[:min_ms], lat[:max_ms]
      printf "  %-22s %s ms\n", "Jitter:",
             jit[:jitter_ms].to_s.colorize(gc.call(jit[:grade]))
      printf "  %-22s %s%%  (%s/%s lost)\n", "Packet Loss:",
             loss[:loss_percent].to_s.colorize(gc.call(loss[:grade])),
             loss[:lost], loss[:sent]
      printf "  %-22s %s bytes (%s)\n", "MTU:", mtu[:optimal_mtu], mtu[:status]
      sc_color = score[:score] >= 75 ? :green : score[:score] >= 50 ? :yellow : :red
      printf "\n  %-22s %s/100  Grade: %s\n", "Quality Score:",
             score[:score].to_s.colorize(sc_color),
             score[:grade].colorize(sc_color)
    end
  end
end