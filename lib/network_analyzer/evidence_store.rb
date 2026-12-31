# frozen_string_literal: true

require 'json'
require 'time'
require 'fileutils'
require 'securerandom'

module NetworkAnalyzer
  # Bölümlerden gelen gerçek sonuçları rapor için tek bir yerde toplar.
  #
  # Ağa çıkmaz, tarama başlatmaz. Yalnızca çağıranın verdiği sonucu
  # `STATE[:evidence]` altına zaman damgası ve kaynak bilgisiyle ekler.
  # Kayıtlar `data/evidence.json` altında atomik olarak saklanır; dashboard
  # yeniden başladığında rapor bölümleri bu kayıtları kaybetmez.
  # `simulated` alanı her zaman false'tur; simülasyon kaydı kabul edilmez.
  module EvidenceStore
    MAX_PER_SECTION = 200
    VERSION = 1
    STORAGE_ENV = 'NETANALYZER_EVIDENCE_FILE'

    class << self
      def storage_path
        override = ENV[STORAGE_ENV].to_s.strip
        return override unless override.empty?
        File.join(NetworkAnalyzer.root, 'data', 'evidence.json')
      end
      alias path storage_path

      def ensure_dir
        FileUtils.mkdir_p(File.dirname(storage_path))
        File.dirname(storage_path)
      end

      def record(state, section:, target:, status:, source:, data:, note: nil)
        return nil unless state.is_a?(Hash)
        section = section.to_s
        return nil unless section.match?(/\A[a-z0-9_]+\z/)
        return nil if simulated?(data)

        entry = {
          id: SecureRandom.hex(6),
          section: section,
          target: clean(target || target_from(data), 250),
          status: clean(status || status_from(data) || 'completed', 40),
          source: clean(source, 160),
          recorded_at: Time.now.iso8601,
          parameters: parameters_from(data),
          confidence: confidence_from(data),
          simulated: false,
          note: clean(note, 300),
          data: prepare(data)
        }

        mutex.synchronize do
          state[:evidence] ||= {}
          list = (state[:evidence][section] ||= [])
          list << entry
          list.shift while list.length > MAX_PER_SECTION
          persist_locked(state)
        end
        entry
      rescue StandardError
        entry
      end

      # Yanıt rapor kanıtı olarak kaydedilebilir mi? Hata/ret/erişilemezlik
      # durumları denetim günlüğünde kalır ama rapor bölümünü "dolu" göstermez.
      REJECT_STATUSES = %w[
        error denied refused forbidden unauthorized not_authorized unavailable
        skipped empty not_found timeout failed cancelled scoring_error
        unexpected_response unknown blocked rejected invalid
      ].freeze
      SUCCESS_STATUSES = %w[completed ok available no_record observed analyzed imported].freeze

      def recordable_result?(data)
        return false unless data.is_a?(Hash)
        status = (data[:status] || data['status']).to_s.strip.downcase
        reason = (data[:reason] || data['reason']).to_s.strip.downcase
        return false if REJECT_STATUSES.include?(status)
        # `status: completed` olsa bile ayrıştırma/çalıştırma hatası taşıyan
        # yanıtlar (ör. pcap parse_error) kanıt sayılmaz.
        return false if reason == 'error' || reason.end_with?('_error')
        return false if data[:ok] == false || data['ok'] == false
        has_error = data[:error] || data['error']
        return false if has_error && !SUCCESS_STATUSES.include?(status)
        true
      end

      def for_section(state, section)
        state = state.is_a?(Hash) ? state : {}
        evidence = state[:evidence].is_a?(Hash) ? state[:evidence] : {}
        Array(evidence[section.to_s] || evidence[section.to_sym])
      end

      def sections(state)
        state = state.is_a?(Hash) ? state : {}
        evidence = state[:evidence].is_a?(Hash) ? state[:evidence] : {}
        evidence.each_with_object([]) do |(section, rows), keys|
          keys << section.to_s if Array(rows).any?
        end
      end

      def any?(state)
        sections(state).any?
      end

      def clear(state)
        return nil unless state.is_a?(Hash)
        mutex.synchronize do
          state[:evidence] = {}
          persist_locked(state)
        end
        state[:evidence]
      rescue StandardError
        state[:evidence]
      end

      # Diskten normalize edilmiş kanıt havuzunu okur. Bozuk/eksik dosya
      # sunucuyu düşürmez; boş havuz döner. `simulated` kayıtlar reddedilir.
      def load
        file = storage_path
        return {} unless File.file?(file)
        raw = JSON.parse(File.read(file, encoding: 'UTF-8'), symbolize_names: true)
        normalize_store(raw)
      rescue StandardError
        {}
      end

      # Kalıcı kayıtları STATE'e yükler. Mevcut bellekteki kayıtlar varsa
      # (ör. testte önceden doldurulmuş STATE) korunur ve diskle birleştirilir.
      def load_into(state, merge: true)
        return {} unless state.is_a?(Hash)
        loaded = load
        mutex.synchronize do
          if merge && state[:evidence].is_a?(Hash)
            merged = normalize_store(evidence: state[:evidence])
            loaded.each do |section, rows|
              target = (merged[section] ||= [])
              existing_ids = target.map { |e| e[:id] }.compact
              rows.each { |row| target << row unless existing_ids.include?(row[:id]) }
              target.shift while target.length > MAX_PER_SECTION
            end
            state[:evidence] = merged
          else
            state[:evidence] = loaded
          end
        end
        state[:evidence]
      end

      def save(state)
        mutex.synchronize { persist_locked(state) }
        true
      rescue StandardError
        false
      end

      # İç içe `simulated: true` varsa kaydı reddet.
      def simulated?(value, depth = 0)
        return false if depth > 6
        case value
        when Hash
          return true if value[:simulated] == true || value['simulated'] == true
          value.any? { |_k, v| simulated?(v, depth + 1) }
        when Array
          value.any? { |v| simulated?(v, depth + 1) }
        else
          false
        end
      end

      private

      def mutex
        @mutex ||= Mutex.new
      end

      def persist_locked(state)
        evidence = state.is_a?(Hash) && state[:evidence].is_a?(Hash) ? state[:evidence] : {}
        normalized = normalize_store(evidence: evidence)
        payload = {
          version: VERSION,
          updated_at: Time.now.iso8601,
          evidence: normalized
        }
        ensure_dir
        file = storage_path
        tmp = "#{file}.#{Process.pid}.#{Thread.current.object_id}.tmp"
        File.write(tmp, JSON.pretty_generate(payload), encoding: 'UTF-8')
        File.rename(tmp, file)
      rescue StandardError => e
        begin
          File.delete(tmp) if defined?(tmp) && tmp && File.exist?(tmp)
        rescue StandardError
          nil
        end
        warn "EvidenceStore persist failed: #{e.class}: #{e.message}" if ENV['NETANALYZER_DEBUG_EVIDENCE']
        false
      end

      def normalize_store(raw)
        raw = {} unless raw.is_a?(Hash)
        source = if raw[:evidence].is_a?(Hash)
                   raw[:evidence]
                 elsif raw['evidence'].is_a?(Hash)
                   raw['evidence']
                 else
                   raw
                 end
        source.each_with_object({}) do |(section, rows), out|
          key = section.to_s
          next unless key.match?(/\A[a-z0-9_]+\z/)
          list = Array(rows).filter_map do |row|
            normalize_entry(row, key)
          end
          list = list.last(MAX_PER_SECTION)
          out[key] = list unless list.empty?
        end
      end

      def normalize_entry(row, section)
        return nil unless row.is_a?(Hash)
        value = lambda do |key|
          row.key?(key) ? row[key] : row[key.to_s]
        end
        data = value.call(:data)
        return nil if data.nil? || simulated?(data) || simulated?(row)
        id = value.call(:id).to_s.strip
        id = SecureRandom.hex(6) unless id.match?(/\A[0-9a-f]{6,32}\z/)
        data = deep_symbolize(data)
        params = value.call(:parameters)
        params = parameters_from(data) unless params.is_a?(Hash) || params.is_a?(Array)
        confidence = value.call(:confidence)
        confidence = confidence_from(data) if confidence.nil? || confidence.to_s.strip.empty?
        {
          id: id,
          section: section,
          target: clean(value.call(:target) || target_from(data), 250),
          status: clean(value.call(:status) || status_from(data) || 'completed', 40),
          source: clean(value.call(:source), 160),
          recorded_at: clean(value.call(:recorded_at) || Time.now.iso8601, 60),
          parameters: params.nil? ? nil : prepare(params),
          confidence: confidence.nil? ? nil : clean(confidence, 40),
          simulated: false,
          note: clean(value.call(:note), 300),
          data: prepare(data)
        }
      rescue StandardError
        nil
      end

      def deep_symbolize(value, depth = 0)
        return value if depth > 10
        case value
        when Hash
          value.each_with_object({}) do |(k, v), out|
            out[k.to_s.to_sym] = deep_symbolize(v, depth + 1)
          end
        when Array
          value.first(500).map { |v| deep_symbolize(v, depth + 1) }
        else
          value
        end
      end

      # Rapor havuzunun bellekte şişmemesi için derin kopya alır; çok büyük
      # gövde alanlarını atar ve uzun metinleri kısaltır. Kayıt yine gerçektir.
      DROP_KEYS = %w[body raw_body html raw response_body content].freeze
      MAX_STRING = 2000

      def prepare(value, depth = 0)
        return value if depth > 8
        case value
        when Hash
          value.each_with_object({}) do |(k, v), out|
            key = k.to_s
            next if DROP_KEYS.include?(key.downcase)
            out[k] = prepare(v, depth + 1)
          end
        when Array
          value.first(500).map { |v| prepare(v, depth + 1) }
        when String
          text = value
          text = text.encode('UTF-8', invalid: :replace, undef: :replace, replace: '?') rescue text
          text.length > MAX_STRING ? text[0, MAX_STRING] + '…' : text
        when Time
          value.iso8601
        else
          value
        end
      end

      PARAMETER_KEYS = %i[
        type module target port ports duration intensity port_count dns_domain
        path paths url domain query profile action action_name method scheme
        timeout count concurrency stages interface filter limit kind online
        community_mode selectors
      ].freeze

      def parameters_from(data)
        return nil unless data.is_a?(Hash)
        explicit = data[:parameters] || data['parameters']
        return explicit if explicit.is_a?(Hash) || explicit.is_a?(Array)
        out = {}
        PARAMETER_KEYS.each do |key|
          value = data.key?(key) ? data[key] : data[key.to_s]
          next if value.nil?
          next if value.respond_to?(:empty?) && value.empty?
          out[key] = value.is_a?(String) ? value[0, 400] : value
        end
        out.empty? ? nil : out
      end

      def confidence_from(data)
        return nil unless data.is_a?(Hash)
        value = data[:confidence] || data['confidence']
        return nil if value.nil? || value.to_s.strip.empty?
        value.to_s.strip[0, 40]
      end

      def status_from(data)
        return nil unless data.is_a?(Hash)
        value = data[:status] || data['status']
        value.nil? ? nil : value.to_s
      end

      def target_from(data)
        return '' unless data.is_a?(Hash)
        %i[target ip domain url host email input query].each do |key|
          value = data[key] || data[key.to_s]
          return value unless value.nil? || value.to_s.strip.empty?
        end
        %w[target ip domain url host email input query].each do |key|
          value = data[key]
          return value unless value.nil? || value.to_s.strip.empty?
        end
        ''
      end

      def clean(value, max = 300)
        return '' if value.nil?
        text = value.to_s
        text = text.encode('UTF-8', invalid: :replace, undef: :replace, replace: '?') rescue text
        text.gsub(/\s+/, ' ').strip[0, max].to_s
      end
    end
  end
end
