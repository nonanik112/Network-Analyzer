# frozen_string_literal: true

require 'json'
require 'time'
require 'securerandom'

module NetworkAnalyzer
  # Bölümlerden gelen gerçek sonuçları rapor için tek bir yerde toplar.
  #
  # Ağa çıkmaz, tarama başlatmaz. Yalnızca çağıranın verdiği sonucu
  # `STATE[:evidence]` altına zaman damgası ve kaynak bilgisiyle ekler.
  # `simulated` alanı her zaman false'tur; simülasyon kaydı kabul edilmez.
  module EvidenceStore
    MAX_PER_SECTION = 200

    class << self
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
          simulated: false,
          note: clean(note, 300),
          data: prepare(data)
        }

        state[:evidence] ||= {}
        list = (state[:evidence][section] ||= [])
        list << entry
        list.shift while list.length > MAX_PER_SECTION
        entry
      end

      # Yanıt rapor kanıtı olarak kaydedilebilir mi? Hata/ret/erişilemezlik
      # durumları rapor bölümünü "dolu" göstermez; denetim günlüğünde kalır.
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
        Array((state[:evidence] || {})[section.to_s])
      end

      def sections(state)
        state = state.is_a?(Hash) ? state : {}
        (state[:evidence] || {}).each_with_object([]) do |(section, rows), keys|
          keys << section if Array(rows).any?
        end
      end

      def any?(state)
        sections(state).any?
      end

      def clear(state)
        state[:evidence] = {} if state.is_a?(Hash)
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
        else
          value
        end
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
