# lib/network_analyzer/mitre_engine.rb
# MITRE ATT&CK eşlemesi — YALNIZCA resmi çevrimdışı STIX feed'inden.
# Feed yoksa unavailable döner; asla uydurma technique ID / TTP üretilmez.
# Eşleme tablosu kodda açıkça tanımlıdır ve feed'de varlığı doğrulanır.

require 'json'
require 'time'

module NetworkAnalyzer
  module MitreEngine
    FEED_PATH = ENV['NETANALYZER_MITRE_FEED'] ||
                File.expand_path('../../config/mitre_attack.json', __dir__)

    # Yalnızca aktif saldırı davranışı gösteren kendi modüllerimizi eşleriz.
    # Savunma/okuma modülleri (honeypot, cloud, dhcp, credentialed, ml)
    # kasıtlı olarak listeye alınmaz — onları attack technique diye etiketlemek yanlış olur.
    MODULE_TECHNIQUES = {
      'port_scan'        => ['T1595'],
      'deep_probe'       => ['T1595'],
      'vuln_scan'        => ['T1595.002'],
      'web_app_test'     => ['T1595.002'],
      'exploit_verified' => ['T1190']
    }.freeze

    @mutex = Mutex.new
    @index = nil
    @error = nil
    @loaded_from = nil

    class << self
      def status
        ensure_loaded
        available = !@index.nil?
        {
          status: available ? 'available' : 'unavailable',
          simulated: false,
          available: available,
          feed_path: FEED_PATH,
          loaded_from: @loaded_from,
          technique_count: @index ? @index.length : 0,
          error: @error,
          note: @index ? nil : "MITRE ATT&CK STIX feed'i yüklenemedi. config/mitre_attack.json veya NETANALYZER_MITRE_FEED ayarlayın; örnek TTP üretilmez."
        }
      end

      def reset!
        @mutex.synchronize { @index = nil; @error = nil; @loaded_from = nil }
      end

      # findings: [{source:'vuln_scan', id:'...', detail:'...'}, ...]
      def map(findings)
        ensure_loaded
        feed = status
        base = {
          feed: feed,
          simulated: false,
          timestamp: Time.now.iso8601,
          mapping_table: MODULE_TECHNIQUES
        }
        return sanitize(base.merge(
          status: 'unavailable',
          reason: 'mitre_feed_unavailable',
          techniques: [],
          note: "Resmi ATT&CK feed'i olmadan technique eşlemesi yapılmaz."
        )) unless @index

        items = Array(findings).select { |f| f.is_a?(Hash) }
        matched = {}
        unmapped_findings = []
        unresolved_ids = []

        items.each do |f|
          ids = MODULE_TECHNIQUES[f['source'].to_s] || MODULE_TECHNIQUES[f[:source].to_s] || []
          if ids.empty?
            unmapped_findings << {
              source: safe_text(f['source'] || f[:source], 64),
              reason: 'no_declared_technique_mapping'
            }
            next
          end
          ids.each do |id|
            tech = @index[id]
            unless tech
              unresolved_ids << id unless unresolved_ids.include?(id)
              next
            end
            slot = (matched[id] ||= { technique: tech, evidence: [] })
            slot[:evidence] << {
              source: id.to_s.empty? ? nil : safe_text(f['source'] || f[:source], 64),
              finding_id: safe_text(f['id'] || f[:finding_id] || f[:id], 128),
              detail: safe_text(f['detail'] || f[:description], 240)
            }.compact
          end
        end

        techniques = matched.map do |id, slot|
          {
            technique_id: id,
            name: slot[:technique][:name],
            tactics: slot[:technique][:tactics],
            data_sources: slot[:technique][:data_sources],
            evidence_count: slot[:evidence].length,
            evidence: slot[:evidence].first(25),
            verified_against_feed: true,
            note: "Bu ID resmi feed'de doğrulandı; kanıt yalnızca gerçek bulgulardan gelir."
          }
        end.sort_by { |t| -t[:evidence_count] }

        feed_ids = MODULE_TECHNIQUES.values.flatten.uniq
        without_evidence = (feed_ids - matched.keys).uniq

        sanitize(base.merge(
          status: 'completed',
          techniques: techniques,
          findings_total: items.length,
          findings_mapped: items.length - unmapped_findings.length,
          coverage_ratio: items.empty? ? 0.0 : ((items.length - unmapped_findings.length).to_f / items.length).round(3),
          techniques_without_evidence: without_evidence.map { |id| { technique_id: id, name: @index[id]&.dig(:name) } },
          unresolved_mapping_ids: unresolved_ids.uniq,
          unmapped_findings: unmapped_findings,
          control_validation: {
            status: 'not_evaluated',
            reason: 'Kontrol doğrulaması ayrı modülde ve gerçek telemetri gerektirir; burada varsayılan "çalışıyor" denmez.'
          }
        ))
      rescue => e
        sanitize(base.merge(
          status: 'error', reason: e.class.to_s,
          error: safe_text(e.message, 200), techniques: []
        ))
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
          data = JSON.parse(File.read(FEED_PATH))
          objects = data.is_a?(Hash) ? (data['objects'] || data['techniques'] || []) : []
          raise 'empty_feed' if objects.empty?

          index = {}
          objects.each do |obj|
            next unless obj.is_a?(Hash) && obj['type'] == 'attack-pattern'
            next if obj['revoked'] == true || obj['x_mitre_deprecated'] == true
            ref = Array(obj['external_references']).find do |r|
              r.is_a?(Hash) && r['source_name'].to_s == 'mitre-attack' && !r['external_id'].to_s.empty?
            end
            next unless ref
            index[ref['external_id']] = {
              name: obj['name'].to_s,
              tactics: Array(obj['kill_chain_phases']).map { |p| p['phase_name'].to_s }.reject(&:empty?).uniq,
              data_sources: Array(obj['x_mitre_data_sources']).first(20).map(&:to_s)
            }
          end
          raise 'no_attack_patterns' if index.empty?
          @index = index
          @loaded_from = FEED_PATH
          @error = nil
        end
      rescue JSON::ParserError => e
        @error = "invalid_json: #{e.message[0, 120]}"
      rescue => e
        @error = "#{e.class}: #{e.message.to_s[0, 120]}"
      end

      # Windows yerel kodlaması (IBM857) JSON üretimini bozmamalı.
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
end
