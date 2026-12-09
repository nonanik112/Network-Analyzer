# frozen_string_literal: true

require 'json'
require 'time'
require 'fileutils'
require 'securerandom'

module NetworkAnalyzer
  # Yerel baseline kayıtları ve iki anlık görüntü arasındaki fark.
  #
  # Ağa çıkmaz, tarama başlatmaz. Yalnızca dashboard STATE'inde bulunan
  # gerçek gözlemleri diske yazar ve iki kayıt arasındaki değişimi hesaplar.
  # Kayıtlar `data/baselines/*.json` altında tutulur (depoya girmez).
  module BaselineStore
    VERSION = 1
    MAX_SNAPSHOTS = 100
    MAX_ROWS = 2000
    ID_PATTERN = /\A[0-9a-f]{8,32}\z/

    class << self
      def dir
        File.join(NetworkAnalyzer.root, 'data', 'baselines')
      end

      def ensure_dir
        FileUtils.mkdir_p(dir)
        dir
      end

      # STATE'ten normalize edilmiş, karşılaştırılabilir bir anlık görüntü üretir.
      def snapshot_from(state, target: nil)
        state ||= {}

        devices = values_of(state[:hosts]).map { |h| normalize_device(h) }.compact
        ports   = collect_ports(state)
        findings = collect_findings(state)
        http    = values_of(state[:http_tests]).map { |h| normalize_http(h) }.compact
        dns     = Array(state[:dns_tests]).map { |h| normalize_dns(h) }.compact

        devices  = dedupe(devices, ->(d) { d[:ip] })
        ports    = dedupe(ports, ->(p) { "#{p[:host]}:#{p[:port]}" })
        findings = dedupe(findings, ->(f) { f[:id] })
        http     = dedupe(http, ->(h) { h[:url] })
        dns      = dedupe(dns, ->(d) { d[:domain] })

        network = state[:current_network].is_a?(Hash) ? state[:current_network] : {}
        target  = clean(target, 200)
        target  = clean(pick(network, :ip, :address, :cidr), 200) if target.empty?
        target  = clean(state[:interface], 120) if target.empty?

        {
          version: VERSION,
          target: target,
          generated_at: Time.now.iso8601,
          counts: {
            devices: devices.length,
            ports: ports.length,
            findings: findings.length,
            http: http.length,
            dns: dns.length
          },
          devices: devices.first(MAX_ROWS),
          ports: ports.first(MAX_ROWS),
          findings: findings.first(MAX_ROWS),
          http: http.first(MAX_ROWS),
          dns: dns.first(MAX_ROWS),
          security: {
            score: state[:security_score],
            risk: state[:risk_score],
            grade: state[:security_grade]
          }
        }
      end

      def save(snapshot, label: nil, note: nil)
        ensure_dir
        id  = SecureRandom.hex(8)
        now = Time.now
        label = clean(label, 80)
        label = "Baseline #{now.strftime('%Y-%m-%d %H:%M')}" if label.empty?

        record = {
          id: id,
          label: label,
          note: clean(note, 500),
          created_at: now.iso8601,
          target: clean(snapshot[:target], 200),
          counts: snapshot[:counts] || {},
          snapshot: snapshot
        }

        path = File.join(dir, "#{id}.json")
        tmp  = "#{path}.#{Process.pid}.tmp"
        File.write(tmp, JSON.pretty_generate(record))
        File.rename(tmp, path)
        prune
        metadata(record)
      end

      def list
        ensure_dir
        Dir.glob(File.join(dir, '*.json')).filter_map do |path|
          begin
            metadata(JSON.parse(File.read(path), symbolize_names: true))
          rescue StandardError
            nil
          end
        end.sort_by { |m| m[:created_at].to_s }.reverse
      end

      def load(id)
        id = id.to_s
        return nil unless id.match?(ID_PATTERN)
        path = File.join(dir, "#{id}.json")
        return nil unless File.file?(path)
        JSON.parse(File.read(path), symbolize_names: true)
      rescue StandardError
        nil
      end

      def delete(id)
        id = id.to_s
        return false unless id.match?(ID_PATTERN)
        path = File.join(dir, "#{id}.json")
        return false unless File.file?(path)
        File.delete(path)
        true
      rescue StandardError
        false
      end

      def clear
        ensure_dir
        count = 0
        Dir.glob(File.join(dir, '*.json')).each do |path|
          File.delete(path)
          count += 1
        rescue StandardError
          nil
        end
        count
      end

      # İki baseline kaydı arasındaki farkı döndürür.
      def diff(before_record, after_record)
        before_snap = before_record[:snapshot] || {}
        after_snap  = after_record[:snapshot]  || {}

        devices  = diff_list(before_snap[:devices],  after_snap[:devices],
                             ->(d) { d[:ip] }, %i[mac hostname vendor status])
        ports    = diff_list(before_snap[:ports],    after_snap[:ports],
                             ->(p) { "#{p[:host]}:#{p[:port]}" }, %i[service banner])
        findings = diff_list(before_snap[:findings], after_snap[:findings],
                             ->(f) { f[:id] }, %i[severity title target port cve])
        http     = diff_list(before_snap[:http],     after_snap[:http],
                             ->(h) { h[:url] }, %i[status_code server tls_version])
        dns      = diff_list(before_snap[:dns],      after_snap[:dns],
                             ->(d) { d[:domain] }, %i[a aaaa mx ns txt])

        before_score = before_snap.dig(:security, :score)
        after_score  = after_snap.dig(:security, :score)
        score_delta  = if before_score.is_a?(Numeric) && after_score.is_a?(Numeric)
                         after_score.to_f - before_score.to_f
                       end

        {
          version: VERSION,
          generated_at: Time.now.iso8601,
          from: metadata(before_record),
          to: metadata(after_record),
          summary: {
            devices:  devices[:counts],
            ports:    ports[:counts],
            findings: findings[:counts],
            http:     http[:counts],
            dns:      dns[:counts],
            score_before: before_score,
            score_after: after_score,
            score_delta: score_delta
          },
          devices: devices[:data],
          ports: ports[:data],
          findings: findings[:data],
          http: http[:data],
          dns: dns[:data],
          note: 'Karşılaştırma yalnızca iki baseline anında kayıtlı gözlemleri kapsar; ' \
                'taranmamış hedef "kaldırıldı" sayılmaz.'
        }
      end

      def metadata(record)
        {
          id: record[:id].to_s,
          label: record[:label].to_s,
          note: record[:note].to_s,
          created_at: record[:created_at].to_s,
          target: record[:target].to_s,
          counts: record[:counts] || {}
        }
      end

      private

      def prune
        files = Dir.glob(File.join(dir, '*.json')).sort_by { |p| File.mtime(p) }.reverse
        files.drop(MAX_SNAPSHOTS).each { |p| File.delete(p) rescue nil }
      end

      def values_of(obj)
        case obj
        when Hash then obj.values
        when Array then obj
        else []
        end
      end

      def pick(hash, *keys)
        return nil unless hash.respond_to?(:[])
        keys.each do |key|
          value = hash[key]
          return value unless value.nil?
        end
        nil
      end

      def clean(value, max = 300)
        return '' if value.nil?
        value = value.to_s
        value = value.encode('UTF-8', invalid: :replace, undef: :replace, replace: '?') rescue value
        value.gsub(/\s+/, ' ').strip[0, max].to_s
      end

      def clean_array(value, max = 40)
        Array(value).map { |v| clean(v, 200) }.reject(&:empty?).uniq.sort.first(max)
      end

      def dedupe(rows, key_proc)
        index = {}
        rows.each do |row|
          key = key_proc.call(row).to_s
          next if key.empty?
          index[key] = row
        end
        index.values
      end

      def normalize_device(raw)
        return nil unless raw.is_a?(Hash)
        ip = clean(pick(raw, :ip, :address), 80)
        return nil if ip.empty?
        {
          ip: ip,
          mac: clean(pick(raw, :mac, :hwaddr), 40),
          hostname: clean(pick(raw, :hostname, :name, :dns_name), 200),
          vendor: clean(pick(raw, :vendor, :manufacturer), 120),
          status: clean(pick(raw, :status, :state), 40)
        }
      end

      def collect_ports(state)
        rows = []
        scans = []
        (values_of(state[:portscan_results]) + values_of(state[:nmap_results])).each_with_index do |scan, index|
          next unless scan.is_a?(Hash)
          host = clean(pick(scan, :target, :host, :ip), 200)
          next if host.empty?
          timestamp = pick(scan, :completed_at, :end_time, :finished_at, :start_time, :tested_at, :timestamp).to_s
          scans << { scan: scan, host: host, timestamp: timestamp, index: index }
        end

        # Aynı hedef için yalnızca en son taramayı kullan. Böylece farklı port
        # listeleriyle yapılan taramalar birleşip "kaldırılan port"u gizlemez.
        latest = {}
        scans.each do |entry|
          current = latest[entry[:host]]
          newer = current.nil? ||
                  entry[:timestamp] > current[:timestamp] ||
                  (entry[:timestamp] == current[:timestamp] && entry[:index] >= current[:index])
          latest[entry[:host]] = entry if newer
        end

        latest.each_value do |entry|
          host = entry[:host]
          scan = entry[:scan]
          entries = Array(pick(scan, :open_ports)) + Array(pick(scan, :ports))
          entries.each do |port_entry|
            case port_entry
            when Integer
              rows << { host: host, port: port_entry, service: '', banner: '' }
            when String
              next unless port_entry.match?(/\A\d{1,5}\z/)
              rows << { host: host, port: port_entry.to_i, service: '', banner: '' }
            when Hash
              port = pick(port_entry, :port, :number).to_i
              next unless port.between?(1, 65_535)
              port_state = clean(pick(port_entry, :state, :status), 30).downcase
              next if !port_state.empty? && !%w[open open\|filtered].include?(port_state)
              rows << {
                host: host,
                port: port,
                service: clean(pick(port_entry, :service, :name), 80),
                banner: clean(pick(port_entry, :banner, :version, :product), 200)
              }
            end
          end
        end

        # Bazı cihaz kayıtları portları kendi üzerinde taşıyabilir.
        values_of(state[:hosts]).each do |host_row|
          next unless host_row.is_a?(Hash)
          ip = clean(pick(host_row, :ip, :address), 80)
          next if ip.empty?
          Array(pick(host_row, :ports, :open_ports)).each do |entry|
            port = entry.is_a?(Hash) ? pick(entry, :port, :number).to_i : entry.to_i
            next unless port.between?(1, 65_535)
            rows << {
              host: ip, port: port,
              service: entry.is_a?(Hash) ? clean(pick(entry, :service, :name), 80) : '',
              banner: entry.is_a?(Hash) ? clean(pick(entry, :banner), 200) : ''
            }
          end
        end
        rows
      end

      def collect_findings(state)
        raw = if defined?(NetworkAnalyzer::FindingAggregator)
                snapshot = NetworkAnalyzer::FindingAggregator.snapshot(state) rescue nil
                Array(snapshot && snapshot[:findings])
              else
                Array(state[:vulnerabilities])
              end

        raw.filter_map do |finding|
          next unless finding.is_a?(Hash)
          title = clean(pick(finding, :title, :name), 240)
          target = clean(pick(finding, :target, :host, :ip), 200)
          next if title.empty? && target.empty?
          port = pick(finding, :port).to_i
          id = clean(pick(finding, :id, :fingerprint), 240)
          if id.empty?
            id = [target.downcase, port, title.downcase].join('|')
          end
          {
            id: id,
            title: title,
            target: target,
            port: port,
            severity: clean(pick(finding, :severity, :risk), 40).downcase,
            cve: clean(pick(finding, :cve, :cve_id), 40).upcase
          }
        end
      end

      def normalize_http(raw)
        return nil unless raw.is_a?(Hash)
        url = clean(pick(raw, :url, :final_url), 500)
        return nil if url.empty?
        {
          url: url,
          status_code: pick(raw, :status_code, :status).to_i,
          server: clean(pick(raw, :server), 120),
          tls_version: clean(pick(raw, :tls_version, :ssl_version), 40)
        }
      end

      def normalize_dns(raw)
        return nil unless raw.is_a?(Hash)
        domain = clean(pick(raw, :domain, :host), 253).downcase
        return nil if domain.empty?
        records = pick(raw, :records)
        records = {} unless records.is_a?(Hash)
        {
          domain: domain,
          a: clean_array(pick(records, :A, 'A', :a)),
          aaaa: clean_array(pick(records, :AAAA, 'AAAA', :aaaa)),
          mx: clean_array(pick(records, :MX, 'MX', :mx)),
          ns: clean_array(pick(records, :NS, 'NS', :ns)),
          txt: clean_array(pick(records, :TXT, 'TXT', :txt))
        }
      end

      def diff_list(before_rows, after_rows, key_proc, fields)
        before = index_rows(before_rows, key_proc)
        after  = index_rows(after_rows, key_proc)

        added   = (after.keys - before.keys).map { |k| after[k] }
        removed = (before.keys - after.keys).map { |k| before[k] }
        changed = (before.keys & after.keys).filter_map do |key|
          b = before[key]
          a = after[key]
          changes = fields.each_with_object({}) do |field, h|
            bv = comparable(b[field])
            av = comparable(a[field])
            h[field] = [bv, av] if bv != av
          end
          next if changes.empty?
          { key: key, before: b, after: a, changes: changes }
        end

        {
          counts: { added: added.length, removed: removed.length, changed: changed.length },
          data: {
            added: added.first(MAX_ROWS),
            removed: removed.first(MAX_ROWS),
            changed: changed.first(MAX_ROWS)
          }
        }
      end

      def index_rows(rows, key_proc)
        Array(rows).each_with_object({}) do |row, index|
          next unless row.is_a?(Hash)
          key = key_proc.call(row).to_s
          next if key.empty?
          index[key] = row
        end
      end

      def comparable(value)
        case value
        when Array then value.map { |v| clean(v, 200) }.sort
        when Hash then value.sort.to_h
        when nil then ''
        else clean(value, 300)
        end
      end
    end
  end
end
