# lib/network_analyzer/cve_engine.rb
# Çevrimdışı CVE korelasyon motoru.
# NVD 2.0 JSON akışını (CVE_data_version 4.0) yerel dosyadan yükler,
# tespit edilen servis/ürün/sürümü gerçek CPE aralıklarıyla eşleştirir.
# Veri yoksa örnek CVE üretmez; available:false döner.

require 'json'
require 'time'

module NetworkAnalyzer
  module CveEngine
    FEED_PATH = ENV['NETANALYZER_CVE_FEED'] ||
                File.expand_path('../../config/nvd_feed.json', __dir__)

    @mutex    = Mutex.new
    @index    = nil
    @loaded_from = nil
    @error    = nil

    class << self
      def status
        ensure_loaded
        {
          available: !@index.nil?,
          feed_path: FEED_PATH,
          loaded_from: @loaded_from,
          cve_count: @index ? @index.length : 0,
          error: @error,
          note: @index ? nil : 'NVD JSON akışı yüklenemedi. config/nvd_feed.json veya NETANALYZER_CVE_FEED ayarlayın; örnek CVE üretilmez.'
        }
      end

      def available?
        ensure_loaded
        !@index.nil?
      end

      # Tek bir CVE kimliği için gerçek NVD kaydı. Feed yoksa nil.
      # Uydurma skor/description üretilmez.
      def lookup(cve_id)
        id = cve_id.to_s.strip.upcase
        return nil if id.empty?
        ensure_loaded
        return nil unless @index
        @mutex.synchronize do
          @index.find { |e| e[:id].to_s.upcase == id }
        end
      end

      def reset!
        @mutex.synchronize { @index = nil; @loaded_from = nil; @error = nil }
      end

      # product: 'openssh', 'apache', 'redis' ... ; version: '7.2'
      def match(product:, version:, vendor: nil, limit: 25)
        ensure_loaded
        return unavailable(product, version) unless @index

        p = normalize(product.to_s)
        v = version.to_s.strip
        return unavailable(product, version, 'version_unknown') if v.empty?

        hits = []
        @mutex.synchronize do
          @index.each do |entry|
            next unless entry[:products].any? { |cand| product_match?(p, cand, vendor) }
            entry[:ranges].each do |range|
              verdict = version_in_range?(v, range)
              next unless verdict
              hits << {
                cve_id: entry[:id],
                cvss_score: entry[:cvss_score],
                cvss_vector: entry[:cvss_vector],
                severity: severity_for(entry[:cvss_score]),
                description: entry[:description],
                published: entry[:published],
                matched_product: p,
                matched_version: v,
                version_constraint: range_label(range),
                evidence: "CPE #{range[:criteria]} ile #{p} #{v} eşleşti",
                verification: 'version_range_only',
                verified: false,
                note: 'Sürüm aralığı eşleşmesi; hedefte yamalı olabilir. Doğrulama gerektirir.'
              }
              break
            end
          end
        end

        hits.sort_by { |h| -(h[:cvss_score] || 0) }.first(limit)
      rescue => e
        unavailable(product, version, "match_error: #{e.message[0, 120]}")
      end

      private

      def ensure_loaded
        return if @index
        @mutex.synchronize do
          return if @index
          unless File.file?(FEED_PATH)
            @error = 'feed_file_missing'
            return
          end
          raw = File.read(FEED_PATH)
          data = JSON.parse(raw)
          vulns = data['vulnerabilities'] || data['CVE_Items'] || []
          raise 'empty_feed' if vulns.empty?

          index = []
          vulns.each do |item|
            cve = item['cve'] || item
            id = cve['id'] || cve['cve_id']
            next unless id
            desc = extract_description(cve)
            score, vector = extract_cvss(cve)
            products = []
            ranges = []
            extract_configs(cve, products, ranges)
            next if ranges.empty?
            index << {
              id: id, description: desc, cvss_score: score, cvss_vector: vector,
              published: cve['published'].to_s, products: products.uniq, ranges: ranges
            }
          end
          raise 'no_indexable_cves' if index.empty?
          @index = index
          @loaded_from = FEED_PATH
          @error = nil
        end
      rescue JSON::ParserError => e
        @error = "invalid_json: #{e.message[0, 120]}"
      rescue => e
        @error = "#{e.message[0, 120]}"
      end

      def extract_description(cve)
        arr = cve.dig('descriptions')
        return '' unless arr
        found = arr.find { |d| d['lang'].to_s =~ /^en/ } || arr.first
        found ? found['value'].to_s[0, 600] : ''
      end

      def extract_cvss(cve)
        metrics = cve['metrics'] || {}
        %w[cvssMetricV40 cvssMetricV31 cvssMetricV30 cvssMetricV2].each do |key|
          list = metrics[key]
          next unless list.is_a?(Array) && list.first
          data = list.first['cvssData'] || {}
          score = data['baseScore'] || list.first['baseScore']
          vector = data['vectorString'] || list.first['vectorString']
          return [score.to_f, vector.to_s] if score
        end
        [nil, nil]
      end

      def extract_configs(cve, products, ranges)
        configs = cve['configurations'] || []
        configs.each do |cfg|
          nodes = cfg['nodes'] || []
          nodes.each do |node|
            (node['cpeMatch'] || []).each do |m|
              next unless m['vulnerable']
              crit = m['criteria'].to_s
              next if crit.empty?
              parts = crit.split(':')
              # cpe:2.3:part:vendor:product:version:...
              vend = parts[3].to_s
              prod = parts[4].to_s
              cpe_version = parts[5].to_s
              products << normalize(prod)
              products << normalize("#{vend}:#{prod}")
              exact = cpe_version
              exact = nil if ['*', '-', ''].include?(exact.to_s)
              ranges << {
                criteria: crit,
                product: normalize(prod), vendor: normalize(vend),
                start_inc: m['versionStartIncluding'],
                start_exc: m['versionStartExcluding'],
                end_inc: m['versionEndIncluding'],
                end_exc: m['versionEndExcluding'],
                exact: exact
              }
            end
          end
        end
      end

      def normalize(s)
        s.to_s.downcase.gsub(/[^a-z0-9_.\-:+]/, '_')
      end

      def product_match?(wanted, candidate, vendor)
        return true if candidate == wanted
        return true if wanted.include?(candidate) || candidate.include?(wanted)
        if vendor && !vendor.to_s.empty?
          return true if candidate == "#{normalize(vendor)}:#{wanted}"
        end
        false
      end

      def version_in_range?(v, range)
        if range[:exact]
          return false unless version_cmp(v, range[:exact]) == 0
        end
        if range[:start_inc] && version_cmp(v, range[:start_inc]) < 0
          return false
        end
        if range[:start_exc] && version_cmp(v, range[:start_exc]) <= 0
          return false
        end
        if range[:end_inc] && version_cmp(v, range[:end_inc]) > 0
          return false
        end
        if range[:end_exc] && version_cmp(v, range[:end_exc]) >= 0
          return false
        end
        true
      end

      # Sayısal parça karşılaştırması: 1.10 > 1.9 (string karşılaştırması değil).
      def version_cmp(a, b)
        sa = a.to_s.split(/[.\-_]/).map { |x| x =~ /\A\d+\z/ ? x.to_i : x.downcase }
        sb = b.to_s.split(/[.\-_]/).map { |x| x =~ /\A\d+\z/ ? x.to_i : x.downcase }
        n = [sa.length, sb.length].max
        n.times do |i|
          x = sa[i]; y = sb[i]
          x = 0 if x.nil?
          y = 0 if y.nil?
          if x.is_a?(Integer) && y.is_a?(Integer)
            return x <=> y if x != y
          else
            xs = x.to_s; ys = y.to_s
            return xs <=> ys if xs != ys
          end
        end
        0
      end

      def range_label(range)
        bits = []
        bits << ">= #{range[:start_inc]}" if range[:start_inc]
        bits << "> #{range[:start_exc]}" if range[:start_exc]
        bits << "<= #{range[:end_inc]}" if range[:end_inc]
        bits << "< #{range[:end_exc]}" if range[:end_exc]
        bits << "= #{range[:exact]}" if range[:exact]
        bits.empty? ? 'any' : bits.join(', ')
      end

      def severity_for(score)
        return nil unless score
        case score
        when 9.0..10.0 then 'critical'
        when 7.0..8.9  then 'high'
        when 4.0..6.9  then 'medium'
        else                 'low'
        end
      end

      def unavailable(product, version, reason = nil)
        [{
          cve_id: nil, cvss_score: nil, severity: nil,
          matched_product: product.to_s, matched_version: version.to_s,
          verification: 'unavailable', verified: false,
          reason: reason || (status[:error] || 'feed_unavailable'),
          note: 'CVE veri akışı yok; eşleştirme yapılmadı. Uydurma CVE döndürülmez.'
        }]
      end
    end
  end
end
