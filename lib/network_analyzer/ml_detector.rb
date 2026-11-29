# lib/network_analyzer/ml_detector.rb
# Gerçek paket istatistiği tabanlı anomali tespiti.
# Eski sürümde: @model varsa bile prediction = {score: 0.0} sabiti,
# identify_outliers -> [], compare_with_baseline -> 0.0 (tamamen sahte).
# Burada eğitilmiş model YOKTUR ve bunu açıkça bildiririz; bunun yerine
# yalnızca GERÇEK yakalanmış paketlerden robust istatistikler üretiriz.

require 'json'
require 'set'

module NetworkAnalyzer
  class AnomalyDetector
    MIN_FLOW_SAMPLES = 5
    MODIFIED_Z_THRESHOLD = 3.5   # Iglewicz-Hoaglin standart eşiği
    HIGH_PORT_FANOUT = 50
    SYN_RATIO_THRESHOLD = 0.5

    def initialize
      @model_trained = false
    end

    # Ana giriş noktası: route gerçek paket dizisini buraya verir.
    def analyze_packets(packets)
      pkts = Array(packets).select { |p| p.is_a?(Hash) }
      base = {
        ml_available: false,
        model_trained: @model_trained,
        method: 'robust_statistics_median_mad',
        packets_analyzed: pkts.length,
        simulated: false,
        timestamp: Time.now.iso8601
      }

      if pkts.empty?
        return sanitize(base.merge(
          status: 'unavailable',
          reason: 'no_packets_captured',
          anomaly_score: nil,
          anomalies: [],
          note: 'Gerçek yakalanmış paket yok; sabit 0.0 anomali skoru üretilmez.'
        ))
      end

      flows = build_flows(pkts)
      flow_stats = flows.map do |key, f|
        {
          flow: key,
          packets: f[:count],
          bytes: f[:bytes],
          mean_length: round(mean(f[:lengths])),
          distinct_dst_ports: f[:dst_ports].size,
          syn_without_ack: f[:syn_no_ack]
        }
      end

      z_bytes = modified_zscores(flow_stats.map { |s| s[:bytes].to_f })
      z_pkts  = modified_zscores(flow_stats.map { |s| s[:packets].to_f })

      anomalies = []
      flow_stats.each_with_index do |s, i|
        next if s[:packets] < MIN_FLOW_SAMPLES
        next unless z_bytes[i].abs >= MODIFIED_Z_THRESHOLD || z_pkts[i].abs >= MODIFIED_Z_THRESHOLD

        anomalies << {
          type: 'statistical_outlier_flow',
          severity: (z_bytes[i].abs >= 7.0 || z_pkts[i].abs >= 7.0) ? 'high' : 'medium',
          evidence: {
            flow: s[:flow], packets: s[:packets], bytes: s[:bytes],
            mean_length: s[:mean_length],
            modified_z_bytes: round(z_bytes[i]),
            modified_z_packets: round(z_pkts[i])
          },
          reason: 'Gerçek akış sayaçları median/MAD modified z-score eşiğini aştı.'
        }
      end

      # Tek kaynaktan çok sayıda farklı hedef port — gerçek sayım.
      pkts.group_by { |p| safe_text(p[:src_ip], 64) }.each do |src, arr|
        ports = arr.map { |p| p[:dst_port].to_i }.select { |x| x.positive? }.uniq
        next if ports.size < HIGH_PORT_FANOUT

        anomalies << {
          type: 'high_port_fanout',
          severity: 'medium',
          evidence: { src_ip: src, distinct_dst_ports: ports.size, packets: arr.size },
          reason: 'Gerçek paketlerde tek kaynaktan yüksek sayıda farklı hedef port görüldü.'
        }
      end

      # SYN/ACK oranı — gerçek TCP flag alanlarından.
      syn_only = pkts.count do |p|
        f = p[:flags]
        f.is_a?(Hash) && f[:syn] && !f[:ack]
      end
      syn_ratio = syn_only.to_f / pkts.length
      if pkts.length >= MIN_FLOW_SAMPLES && syn_ratio >= SYN_RATIO_THRESHOLD
        anomalies << {
          type: 'syn_ratio_elevated',
          severity: syn_ratio >= 0.8 ? 'high' : 'medium',
          evidence: { syn_without_ack: syn_only, packets_analyzed: pkts.length, ratio: round(syn_ratio) },
          reason: 'Gerçek TCP flag verisinde ACK edilmemiş SYN oranı yüksek.'
        }
      end

      protocols = pkts.map { |p| safe_text(p[:protocol], 16) }
      proto_counts = protocols.tally
      score = anomalies.empty? ? 0.0 : [anomalies.length.to_f / [flow_stats.length, 1].max, 1.0].min

      sanitize(base.merge(
        status: 'completed',
        anomaly_score: round(score),
        anomalies: anomalies,
        flows_analyzed: flow_stats.length,
        protocol_counts: proto_counts,
        protocol_entropy: round(normalized_entropy(proto_counts.values)),
        baseline: {
          method: 'median_absolute_deviation',
          threshold: MODIFIED_Z_THRESHOLD,
          min_flow_samples: MIN_FLOW_SAMPLES
        },
        note: 'Skor, eğitilmiş ML modeli değil; gerçek paketlerden hesaplanan istatistiksel sapmaların akışlara oranıdır.'
      ))
    rescue => e
      sanitize(base.merge(
        status: 'error', reason: e.class.to_s,
        error: safe_text(e.message, 200), anomalies: [], anomaly_score: nil
      ))
    end

    # Eski çağrı biçimi korundu; artık sahte sabit döndürmez.
    def detect_anomalies(current_scan)
      packets = if current_scan.is_a?(Hash)
                  current_scan[:packets] || current_scan['packets'] ||
                    current_scan[:captured_packets] || current_scan['captured_packets']
                end
      analyze_packets(packets)
    end

    private

    def build_flows(pkts)
      flows = {}
      pkts.each do |p|
        key = [
          safe_text(p[:src_ip], 64), safe_text(p[:dst_ip], 64),
          p[:src_port].to_i, p[:dst_port].to_i,
          safe_text(p[:protocol], 16)
        ].join('|')
        f = flows[key] ||= { count: 0, bytes: 0, lengths: [], dst_ports: Set.new, syn_no_ack: 0 }
        f[:count] += 1
        f[:bytes] += p[:length].to_i
        f[:lengths] << p[:length].to_f
        f[:dst_ports] << p[:dst_port].to_i
        flags = p[:flags]
        f[:syn_no_ack] += 1 if flags.is_a?(Hash) && flags[:syn] && !flags[:ack]
      end
      flows
    end

    def mean(values)
      return 0.0 if values.empty?
      values.sum / values.length.to_f
    end

    def median(sorted)
      return 0.0 if sorted.empty?
      n = sorted.length
      n.odd? ? sorted[n / 2] : (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
    end

    def modified_zscores(values)
      return Array.new(values.length, 0.0) if values.length < 2
      sorted = values.sort
      med = median(sorted)
      devs = values.map { |v| (v - med).abs }
      mad = median(devs.sort)
      if mad.zero?
        # MAD=0 (çok sayıda özdeş değer) olduğunda klassik modified z
        # çalışmaz. Normal dağılım için tutarlı meanAD tahmini kullanılır.
        mean_ad = mean(devs) * 1.253314
        return Array.new(values.length, 0.0) if mean_ad.zero?
        return values.map { |v| (v - med) / mean_ad }
      end
      values.map { |v| (0.6745 * (v - med)) / mad }
    end

    def normalized_entropy(counts)
      total = counts.sum
      return 0.0 if total <= 0 || counts.length <= 1
      h = -counts.sum { |c| p = c.to_f / total; p * Math.log2(p) }
      h / Math.log2(counts.length)
    end

    def round(v)
      v.to_f.round(3)
    end

    # Windows socket/console mesajları IBM857 gelebilir; JSON üretimi patlamasın.
    def safe_text(value, max = 256)
      s = value.to_s.dup
      begin
        s = s.encode(Encoding::UTF_8, invalid: :replace, undef: :replace, replace: '?')
      rescue
        s = s.force_encoding(Encoding::UTF_8).scrub('?')
      end
      s[0, max]
    end

    def sanitize(obj)
      case obj
      when Hash
        obj.each_with_object({}) { |(k, v), h| h[sanitize(k)] = sanitize(v) }
      when Array
        obj.map { |v| sanitize(v) }
      when String
        safe_text(obj, 4096)
      else
        obj
      end
    end
  end
end
