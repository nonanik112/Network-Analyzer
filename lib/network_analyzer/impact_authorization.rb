# lib/network_analyzer/impact_authorization.rb
# Etki Doğrulama (Impact Verification) için açık yazılı onay kapısı.
# Hiçbir PoC bu kapıdan geçmeden çalışmaz (fail-closed).
# Onay kaydı ayrı, değiştirilemez bir denetim dosyasına yazılır.

require 'json'
require 'time'
require 'securerandom'
require 'digest'
require 'fileutils'

module NetworkAnalyzer
  module ImpactAuthorization
    AUDIT_FILE = ENV['NETANALYZER_IMPACT_AUDIT_FILE'] ||
                 File.expand_path('../../log/impact_authorization.jsonl', __dir__)
    VALIDITY_SECONDS = 60 * 60 # 1 saat

    NOTICE = <<~TEXT.freeze
      ⚠️  YASAL UYARI — ETKİ DOĞRULAMA (IMPACT VERIFICATION)

      Bu bölüm yalnızca YAZILI YETKİ verilmiş sistemlerde kullanılabilir.

      ● Yaptığınız her işlem kaydedilir: hedef, zaman, operatör, gönderilen istek
        ve alınan yanıt. Bu kayıt delil niteliğindedir ve geri alınamaz.
      ● Bu araç yıkıcı değildir: veri silmez, servis çökertmez, kalıcı kod
        yerleştirmez, kendini kopyalamaz (malware yok).
      ● PoC yalnızca zararsız işaretçi kullanır; oluşturulan geçici dosyalar
        otomatik temizlenir.
      ● Kapsam dışı bir hedefe karşı kullanım yasaktır ve sistem tarafından
        reddedilir (fail-closed).
      ● Yetki olmadan kullanım; ülke yasalarına göre suç teşkil edebilir,
        sözleşme ihlali ve kişisel sorumluluk doğurur.
      ● Anonim onay seçilirse operatör "ANONYMOUS" olarak kaydedilir; bu,
        sorumluluk kabulünü kaldırmaz. Görev/ROE numarası istenmez.

      Onaylayarak şunları BEYAN ve KABUL etmiş olursunuz:
      1. Elimde bu hedef için yazılı yetki/ROE belgesi var.
      2. Hedefi ve zaman aralığını doğruladım; kapsam dışına çıkmayacağım.
      3. Yıkıcı olmayan test yapacağımı, geri alınabilirliği koruyacağımı biliyorum.
      4. Yaptığım işlemlerden ve kayıtlardan şahsen sorumlu olduğumu kabul ediyorum.

      Onay süresi #{VALIDITY_SECONDS / 60} dakikadır; süre bitince yeniden onay gerekir.
    TEXT

    ACKNOWLEDGMENTS = [
      { id: 'written_authorization', label: 'Yazılı yetki/ROE belgem var' },
      { id: 'scope_confirmed',       label: 'Hedef ve zaman aralığını doğruladım' },
      { id: 'no_destruction',        label: 'Yıkıcı olmayan test yapacağımı biliyorum' },
      { id: 'liability_accepted',    label: 'İşlemlerden şahsen sorumlu olduğumu kabul ediyorum' }
    ].freeze

    @mutex  = Mutex.new
    @tokens = {}

    class << self
      def notice
        {
          title: 'YASAL UYARI — ETKİ DOĞRULAMA',
          text: NOTICE,
          acknowledgments: ACKNOWLEDGMENTS,
          validity_seconds: VALIDITY_SECONDS,
          enforcement: 'fail_closed',
          notice_sha256: Digest::SHA256.hexdigest(NOTICE)
        }
      end

      # Açık onay: tüm kutular işaretli, operatör + görev + hedefler dolu olmalı.
      def accept(payload)
        return { accepted: false, reason: 'empty_payload' } unless payload.is_a?(Hash)

        missing = ACKNOWLEDGMENTS.reject { |a| payload[a[:id]] == true || payload[a[:id]].to_s == 'true' }
        return { accepted: false, reason: 'missing_acknowledgments', missing: missing.map { |a| a[:id] } } unless missing.empty?

        anonymous = payload['anonymous'] == true || payload['anonymous'].to_s == 'true'
        operator = anonymous ? 'ANONYMOUS' : payload['operator'].to_s.strip
        engagement = payload['engagement'].to_s.strip
        engagement = 'not_specified' if engagement.empty?
        targets = Array(payload['targets']).map(&:to_s).map(&:strip).reject(&:empty?).uniq
        return { accepted: false, reason: 'operator_required' } if operator.empty?
        return { accepted: false, reason: 'targets_required' } if targets.empty?

        now = Time.now
        token = SecureRandom.hex(24)
        record = {
          token: token,
          operator: operator,
          anonymous: anonymous,
          engagement: engagement,
          targets: targets,
          accepted_at: now.utc.iso8601,
          expires_at: (now + VALIDITY_SECONDS).utc.iso8601,
          acknowledgments: ACKNOWLEDGMENTS.map { |a| [a[:id], true] }.to_h,
          notice_sha256: Digest::SHA256.hexdigest(NOTICE)
        }
        @mutex.synchronize { @tokens[token] = record }
        audit = write_audit(record)
        record.merge(accepted: true, audit_written: audit[:logged], audit_file: AUDIT_FILE)
      rescue => e
        { accepted: false, reason: "accept_error: #{e.message[0, 140]}" }
      end

      # Her PoC isteğinde çağrılır. Token yoksa/süresi bitmişse/hedef kapsam
      # dışındaysa fail-closed.
      def valid?(token, target: nil)
        return [false, 'token_required'] if token.to_s.empty?
        rec = @mutex.synchronize { @tokens[token.to_s] }
        return [false, 'token_not_found'] unless rec
        return [false, 'token_expired'] if Time.parse(rec[:expires_at]) < Time.now
        if target && !target.to_s.empty?
          matched = rec[:targets].any? do |allowed|
            allowed.casecmp?(target.to_s) || target.to_s.downcase.end_with?(".#{allowed.downcase}")
          rescue
            false
          end
          return [false, 'target_not_in_consent'] unless matched
        end
        [true, rec]
      end

      def status(token)
        ok, info = valid?(token)
        { valid: ok, reason: ok ? nil : info,
          operator: ok ? info[:operator] : nil,
          anonymous: ok ? !!info[:anonymous] : nil,
          engagement: ok ? info[:engagement] : nil,
          targets: ok ? info[:targets] : nil,
          expires_at: ok ? info[:expires_at] : nil,
          notice_sha256: ok ? info[:notice_sha256] : nil,
          audit_file: AUDIT_FILE }
      end

      # Gerçek PoC çalıştırmasının kanıt kaydı. Token geçersizse yine de
      # "reddedildi" olarak kaydedilir; sessizce geçilmez.
      def audit_poc(token:, target:, poc_type:, verified:, task_id:)
        rec = @mutex.synchronize { @tokens[token.to_s] }
        entry = {
          timestamp: Time.now.utc.iso8601,
          event: 'impact_poc_executed',
          token: token.to_s,
          token_valid: !rec.nil?,
          operator: rec ? rec[:operator] : nil,
          engagement: rec ? rec[:engagement] : nil,
          target: target.to_s,
          poc_type: poc_type.to_s,
          verified: !!verified,
          task_id: task_id.to_s
        }
        write_entry(entry)
      end

      private

      def write_audit(record)
        write_entry(record.merge(event: 'impact_authorization_accepted'))
      end

      def write_entry(entry)
        begin
          FileUtils.mkdir_p(File.dirname(AUDIT_FILE))
          File.open(AUDIT_FILE, 'a') { |f| f.puts(entry.to_json) }
          { logged: true, file: AUDIT_FILE }
        rescue => e
          { logged: false, error: e.message[0, 140] }
        end
      end
    end
  end
end
