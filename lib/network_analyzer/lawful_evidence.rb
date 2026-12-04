# lib/network_analyzer/lawful_evidence.rb
# Lawful Evidence Intake — resmî operatör/kurum raporlarının yerel analizi.
#
# SINIR (değişmez):
#   - Telefon numarasından canlı konum sorgusu YAPMAZ.
#   - Hiçbir operatör/kolluk sistemine bağlanmaz, API çağırmaz, ağ isteği atmaz.
#   - Yalnızca kullanıcının sağladığı rapor metnini/olay kayıtlarını yerelde
#     ayrıştırır, zaman/alan tutarlılığını ve delil zincirini raporlar.
#   - Kişi atfı, "saldırgan şudur", "tam adres budur" gibi hüküm üretmez.
#
# Bu modülün amacı: mahkeme kararına dayalı resmî bir raporun eksiklerini,
# zaman çizelgesini ve delil zincirini görünür kılmak; yeni konum verisi
# toplamamak.

require 'json'
require 'digest'
require 'time'

module NetworkAnalyzer
  module LawfulEvidence
    MAX_INPUT = 500_000
    MAX_TEXT = 4000

    REQUIRED_FIELDS = [
      'Vaka / soruşturma numarası',
      'Mahkeme kararı numarası ve tarihi',
      'Yetkili kurum / kolluk birimi',
      'Operatör / hizmet sağlayıcı',
      'MSISDN / IMSI / IMEI (varsa)',
      'Talep edilen veri türü (HLR/HSS, baz istasyonu, çağrı, IP oturumu, acil konum)',
      'Verinin canlı mı tarihsel mi olduğu',
      'Tarih/saat aralığı ve saat dilimi',
      'Raporu teslim alan kişi/kurum ve teslim tutanağı',
      'Hash / imza / zaman damgası doğrulaması'
    ].freeze

    class << self
      # ---------------------------------------------------------------- status
      def status
        sanitize(
          status: 'available',
          simulated: false,
          local_only: true,
          capabilities: %w[analyze_report request_template chain_of_custody],
          phone_location_api: 'not_available',
          phone_location_policy: 'Telefon numarasından canlı konum yalnızca yetkili operatör/kolluk tarafından, mahkeme kararına istinaden sağlanır. Bu modül böyle bir sorgu yapmaz.',
          note: 'Rapor analizi yereldir; ağ isteği yapılmaz. Sonuç hukuki görüş veya kişi atfı değildir.'
        )
      rescue => e
        error(e)
      end

      # --------------------------------------------------------- analyze_report
      def analyze_report(input)
        input ||= {}
        raw = text(input['raw'] || input[:raw] || input['report'] || input[:report], MAX_INPUT)
        return err('report_required') if raw.strip.empty?

        metadata = extract_metadata(input)
        parsed = parse_report(raw)
        fill_metadata_from_report(metadata, parsed)
        observations = build_observations(metadata, parsed, raw)

        sanitize(
          status: 'completed',
          simulated: false,
          local_only: true,
          sha256: Digest::SHA256.hexdigest(raw),
          bytes: raw.bytesize,
          metadata: metadata,
          parsed: parsed,
          observations: observations,
          attribution: 'not_claimed',
          location_claimed: false,
          note: 'Yalnızca sağlanan rapor metni analiz edildi. Bu modül konum sorgulamaz; rapordaki verilerin doğruluğu ayrıca resmî kanalla teyit edilmelidir.'
        )
      rescue => e
        error(e)
      end

      # -------------------------------------------------------- request_template
      def request_template(input)
        input ||= {}
        metadata = extract_metadata(input)
        template = <<~TEXT
          KURUM: #{blank(metadata[:authority]) ? '[yetkili kurum/kolluk]' : metadata[:authority]}
          VAKA / SORUŞTURMA NO: #{blank(metadata[:case_no]) ? '[vaka no]' : metadata[:case_no]}
          MAHKEME KARARI NO / TARİHİ: #{blank(metadata[:court_order_no]) ? '[karar no]' : metadata[:court_order_no]}
          OPERATÖR / HİZMET SAĞLAYICI: #{blank(metadata[:operator]) ? '[operatör]' : metadata[:operator]}
          ABONE / MSISDN: #{blank(metadata[:msisdn]) ? '[MSISDN]' : metadata[:msisdn]}
          VERİ TÜRÜ: #{blank(metadata[:data_type]) ? '[HLR/HSS, baz istasyonu, çağrı kaydı, IP oturumu, acil konum]' : metadata[:data_type]}
          TARİH ARALIĞI: #{blank(metadata[:period]) ? '[başlangıç - bitiş, saat dilimi]' : metadata[:period]}
          CANLI / TARİHSEL: #{blank(metadata[:live_or_historical]) ? '[canlı mı tarihsel mi]' : metadata[:live_or_historical]}

          Talep:
          Yukarıdaki vaka ve mahkeme kararı kapsamında, belirtilen aboneye ait
          resmî kayıtların ve varsa konum/baz istasyonu verisinin, yetkili
          kurum kanalıyla ve delil zinciri korunarak iletilmesi talep edilir.

          Doğrulama:
          - Raporun hash'i, imzası ve zaman damgası
          - Verinin kaynağı ve üretim zamanı
          - Canlı/tarihsel ayrımı
          - Teslim tutanağı ve teslim alan kişi

          Not: Bu şablon hukuki görüş değildir; yürürlükteki mevzuat ve
          kurum prosedürleri esas alınmalıdır.
        TEXT

        sanitize(
          status: 'available',
          simulated: false,
          local_only: true,
          legal_advice: false,
          template: template,
          required_fields: REQUIRED_FIELDS,
          note: 'Şablon yalnızca resmî kanala başvuru hazırlığı içindir; hiçbir sorgu göndermez.'
        )
      rescue => e
        error(e)
      end

      # ------------------------------------------------------- chain_of_custody
      def chain_of_custody(input)
        input ||= {}
        events = Array(input['events'] || input[:events])
        return err('events_required') if events.empty?

        normalized = events.each_with_index.map do |event, index|
          h = event.is_a?(Hash) ? event : {}
          {
            seq: index + 1,
            at: text(h['at'] || h[:at], 60).strip,
            actor: text(h['actor'] || h[:actor], 200).strip,
            action: text(h['action'] || h[:action], 200).strip,
            from: text(h['from'] || h[:from], 200).strip,
            to: text(h['to'] || h[:to], 200).strip,
            hash: text(h['hash'] || h[:hash], 200).strip
          }
        end

        observations = []
        normalized.each do |event|
          n = event[:seq]
          observations << { id: "missing_at_#{n}", fact: "#{n}. olayda zaman yok.", attention: true } if event[:at].empty?
          observations << { id: "missing_actor_#{n}", fact: "#{n}. olayda aktör yok.", attention: true } if event[:actor].empty?
          observations << { id: "missing_action_#{n}", fact: "#{n}. olayda eylem yok.", attention: true } if event[:action].empty?
        end

        normalized.each_cons(2) do |prev, curr|
          t1 = parse_time(prev[:at])
          t2 = parse_time(curr[:at])
          next unless t1 && t2
          observations << { id: "time_backwards_#{curr[:seq]}", fact: "#{curr[:seq]}. olayın zamanı öncekinden geri.", attention: true } if t2 < t1
        end

        sanitize(
          status: 'completed',
          simulated: false,
          local_only: true,
          events: normalized,
          observations: observations,
          note: 'Delil zinciri yalnızca verilen olaylardan doğrulanır; olayların gerçekliği ayrıca kanıtla teyit edilmelidir.'
        )
      rescue => e
        error(e)
      end

      private

      def extract_metadata(input)
        {
          case_no: text(input['case_no'] || input[:case_no], 120).strip,
          court_order_no: text(input['court_order_no'] || input[:court_order_no], 160).strip,
          authority: text(input['authority'] || input[:authority], 200).strip,
          operator: text(input['operator'] || input[:operator], 200).strip,
          msisdn: normalize_msisdn(input['msisdn'] || input[:msisdn]),
          data_type: text(input['data_type'] || input[:data_type], 200).strip,
          period: text(input['period'] || input[:period], 200).strip,
          live_or_historical: text(input['live_or_historical'] || input[:live_or_historical], 80).strip,
          received_by: text(input['received_by'] || input[:received_by], 200).strip
        }
      end

      def fill_metadata_from_report(metadata, parsed)
        metadata[:case_no] = parsed[:case_numbers].first if blank(metadata[:case_no])
        metadata[:court_order_no] = parsed[:court_orders].first if blank(metadata[:court_order_no])
        metadata[:operator] = parsed[:operators].first if blank(metadata[:operator])
        metadata[:msisdn] = parsed[:msisdns].first if blank(metadata[:msisdn])
        metadata[:period] = parsed[:timestamps].first(2).join(' → ') if blank(metadata[:period]) && !parsed[:timestamps].empty?
      end

      def parse_report(raw)
        s = raw.to_s
        {
          case_numbers: scan_all(s, /(?:Esas|Dosya|Case|Vaka)[^\n:]*[:\s]+([A-Z0-9][A-Z0-9\/.\-]{3,40})/i).first(20),
          court_orders: scan_all(s, /(?:Karar|Mahkeme|Court\s*order)[^\n:]*[:\s]+([A-Z0-9][A-Z0-9\/.\-]{3,60})/i).first(20),
          operators: scan_all(s, /(?:Operat[oö]r|Operator|GSM|Carrier|Hizmet\s*sa[gğ]lay[ıi]c[ıi])[^\n:]*[:\s]+([^\n]{2,80})/i).first(10),
          msisdns: scan_all(s, /(?:\+?90|0)?5\d{9}/).map { |v| normalize_msisdn(v) }.compact.uniq.first(50),
          imsis: scan_all(s, /(?:IMSI)[^\d]{0,12}(\d{15})/i).first(50),
          imeis: scan_all(s, /(?:IMEI)[^\d]{0,12}(\d{15})/i).first(50),
          timestamps: extract_timestamps(s).first(100),
          cell_ids: scan_all(s, /(?:LAC|CID|ECI|eCGI|Cell\s*ID|H[uü]cre)[^\dA-Fx]{0,12}([0-9A-Fx\-]{1,20})/i).first(100),
          coordinates: extract_coordinates(s).first(50),
          addresses: scan_all(s, /(?:Adres|Address)\s*[:\-]\s*([^\n]{3,240})/i).first(20),
          event_types: scan_all(s, /(?:Event|Olay|Kay[ıi]t)\s*[:\-]\s*([^\n]{2,80})/i).first(50)
        }
      end

      def build_observations(metadata, parsed, raw)
        observations = []
        observations << { id: 'case_no_missing', fact: 'Vaka/soruşturma numarası yok.', attention: true } if blank(metadata[:case_no])
        observations << { id: 'court_order_missing', fact: 'Mahkeme kararı numarası/tarihi yok.', attention: true } if blank(metadata[:court_order_no])
        observations << { id: 'authority_missing', fact: 'Yetkili kurum/kolluk bilgisi yok.', attention: true } if blank(metadata[:authority])
        observations << { id: 'operator_missing', fact: 'Operatör/hizmet sağlayıcı bilgisi yok.', attention: true } if blank(metadata[:operator])
        observations << { id: 'msisdn_missing', fact: 'MSISDN/abone numarası yok.', attention: true } if blank(metadata[:msisdn])
        observations << { id: 'timestamp_missing', fact: 'Raporda tarih/saat bulunamadı.', attention: true } if parsed[:timestamps].empty?
        observations << { id: 'location_artifact_missing', fact: 'Baz istasyonu, koordinat veya adres alanı bulunamadı.', attention: true } if parsed[:cell_ids].empty? && parsed[:coordinates].empty? && parsed[:addresses].empty?
        observations << { id: 'coordinates_present', fact: "#{parsed[:coordinates].length} koordinat alanı bulundu; koordinatın doğruluğu ve kaynağı ayrıca teyit edilmeli.", attention: false } unless parsed[:coordinates].empty?
        observations << { id: 'cell_id_present', fact: "#{parsed[:cell_ids].length} hücre/baz istasyonu alanı bulundu; hücre ID tek başına açık adres değildir.", attention: false } unless parsed[:cell_ids].empty?
        observations << { id: 'address_present', fact: "#{parsed[:addresses].length} adres alanı bulundu; adresin kaynağı doğrulanmalı.", attention: false } unless parsed[:addresses].empty?
        observations << { id: 'not_live_tracking', fact: 'Bu analiz canlı konum takibi değildir; yalnızca sağlanan rapor metnini inceler.', attention: false }
        observations << { id: 'report_hash', fact: "Rapor SHA-256: #{Digest::SHA256.hexdigest(raw)}", attention: false }
        observations
      end

      def extract_timestamps(s)
        iso = s.scan(/\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?(?:Z|[+-]\d{2}:?\d{2})?\b/)
        tr = s.scan(/\b\d{2}[.\/-]\d{2}[.\/-]\d{4}\s+\d{2}:\d{2}(?::\d{2})?\b/)
        (iso + tr).map { |v| text(v, 60).strip }.reject(&:empty?).uniq
      end

      def extract_coordinates(s)
        s.scan(/-?\d{1,3}\.\d{3,}\s*[,;]\s*-?\d{1,3}\.\d{3,}/).map { |v| text(v, 80).strip }.uniq
      end

      def scan_all(str, regex)
        str.to_s.scan(regex).flatten.map { |v| text(v, 240).strip }.reject(&:empty?).uniq
      rescue
        []
      end

      def normalize_msisdn(value)
        s = text(value, 32).gsub(/[^\d+]/, '')
        s.empty? ? nil : s
      end

      def parse_time(value)
        Time.parse(value.to_s)
      rescue
        nil
      end

      def blank(value)
        value.to_s.strip.empty?
      end

      def text(value, max = MAX_TEXT)
        s = value.to_s.dup
        begin
          s = s.encode(Encoding::UTF_8, invalid: :replace, undef: :replace, replace: '?') unless s.encoding == Encoding::UTF_8
        rescue
          s = s.force_encoding(Encoding::UTF_8).scrub('?')
        end
        s.delete("\0")[0, max]
      rescue
        value.to_s.b.gsub(/[^\x20-\x7E\r\n\t]/, '?').force_encoding(Encoding::UTF_8)[0, max]
      end

      def sanitize(value)
        case value
        when Hash then value.each_with_object({}) { |(k, v), h| h[k] = sanitize(v) }
        when Array then value.map { |v| sanitize(v) }
        when String then text(value)
        else value
        end
      end

      def err(reason, extra = {})
        sanitize({ status: 'error', ok: false, reason: reason, simulated: false, local_only: true }.merge(extra))
      end

      def error(exc)
        err(exc.class.to_s, message: text(exc.message, 240))
      end
    end
  end
end
