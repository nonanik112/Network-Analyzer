# encoding: UTF-8
# lib/network_analyzer/attack_base.rb
# Saldırı Tabanı — yetkili hedefe karşı zararsız, sınırlı ve geri döndürülebilir
# doğrulama adımları çalıştırır.
#
# Bu modül GERÇEK exploit, kimlik denemesi (brute-force), parola toplama,
# kalıcılık, veri sızdırma veya hizmet kesintisi YAPMAZ. Yalnızca:
# - TCP yönetim yüzeyi erişilebilirliği (banner okuma),
# - HTTP OPTIONS metot listesi,
# - HTTP güvenlik başlığı / çerez bayrağı denetimi,
# - tek isteklik kimlik sınırı (401/403/redirect/2xx) gözlemi,
# - zararsız işaretleyiciyle XSS yansıma kontrolü
# gibi salt-okunur doğrulamaları çalıştırır.
#
# Zorunlu kapılar: consent=true + authorized=true + AuthzScope kapsamı.
# Sahte/sabit sonuç üretilmez; yanıt yoksa açık hata döner.
require 'socket'
require 'timeout'
require 'resolv'
require 'net/http'
require 'openssl'
require 'uri'
require 'ipaddr'
require 'time'
require 'json'
require_relative 'admin_surface'
require_relative 'xss_reflect'

module NetworkAnalyzer
  module AttackBase
    DEFAULT_TARGET = '92.45.62.51'.freeze
    MAX_PORTS = 64
    TRUTHY = [true, 1, '1', 'true', 'yes', 'on', 'evet'].freeze
    BLOCKED_HOSTS = %w[
      metadata.google.internal metadata.azure.internal metadata.tencentyun.com
      metadata.oraclecloud.com metadata.azure.com
    ].freeze
    BLOCKED_IPS = %w[
      169.254.169.254 100.100.100.200 fd00:ec2::254
    ].freeze

    HTTP_HEADER_WHITELIST = %w[
      server x-powered-by content-type content-length location via
      strict-transport-security x-frame-options content-security-policy
      x-content-type-options referrer-policy permissions-policy
      cross-origin-opener-policy cross-origin-resource-policy
    ].freeze

    ACTIONS = {
      'admin_surface_probe' => {
        id: 'admin_surface_probe', name: 'Yönetim Yüzeyi Doğrulama',
        category: 'Aktif / Yönetim',
        description: 'SSH/RDP/VNC/WinRM/SMB/Docker API gibi yönetim portlarına TCP bağlantısı kurar, yalnızca pasif banner okur ve maruziyet riskini sınıflandırır.',
        mitre: ['T1046', 'T1133'],
        required_action: 'vuln', tab: 'remoteadmin', default_port: nil,
        params: { ports: 'virgül/aralık (en fazla 64 port); boşsa 15 yaygın yönetim portu', timeout: '0.5-3 sn (varsayılan 1.5)' },
        safe_note: 'Parola denemesi, oturum açma, komut çalıştırma veya yapılandırma değişikliği yoktur; yalnızca TCP erişilebilirliği ve pasif banner okunur.',
        false_positive_note: 'Güvenlik duvarı/ACL, oran sınırı veya NAT yönetim portunu maskeleyebilir; açık görünen port yönetim erişimi anlamına gelmez, kapalı görünen port engellendi anlamına gelmez.'
      },
      'http_methods_audit' => {
        id: 'http_methods_audit', name: 'HTTP Metot İzin Denetimi',
        category: 'Aktif / Web',
        description: 'Hedef URL’ye tek bir OPTIONS isteği gönderir; Allow başlığındaki izin verilen HTTP metotlarını listeler.',
        mitre: ['T1595.002'],
        required_action: 'vuln', tab: 'xss', default_port: 80,
        params: { scheme: 'http | https', port: '1-65535 (varsayılan 80; https için 443)', path: 'yalnızca yol (varsayılan /)', timeout: '1-10 sn (varsayılan 5)' },
        safe_note: 'Yalnızca OPTIONS isteği gönderilir; TRACE/CONNECT veya gövde içeren yazma metotları denenmez.',
        false_positive_note: 'Ters vekil/CDN OPTIONS isteğini farklı yanıtlayabilir veya Allow başlığını gizleyebilir; Allow listesindeki metot fiilen kabul ediliyor demek değildir.'
      },
      'security_header_audit' => {
        id: 'security_header_audit', name: 'Güvenlik Başlığı ve Çerez Bayrağı Denetimi',
        category: 'Aktif / Web',
        description: 'Hedef URL’ye tek bir GET isteği gönderir; güvenlik başlıklarını ve Set-Cookie bayraklarını (HttpOnly/Secure/SameSite) değerlendirir. Yanıt gövdesi saklanmaz.',
        mitre: ['T1595.002', 'T1592.002'],
        required_action: 'vuln', tab: 'http', default_port: 80,
        params: { scheme: 'http | https', port: '1-65535', path: 'yalnızca yol (varsayılan /)', timeout: '1-10 sn (varsayılan 5)' },
        safe_note: 'Salt okunur tek istek; form gönderilmez, kimlik doğrulanmaz, yanıt gövdesi kaydedilmez.',
        false_positive_note: 'Başlıklar ters vekil/CDN tarafından eklenebilir veya uygulama yolu dışında kalan uç noktalarda farklılık gösterebilir; hata sayfası başlıkları da yanıltabilir.'
      },
      'auth_boundary_probe' => {
        id: 'auth_boundary_probe', name: 'Kimlik Sınırı Gözlemi',
        category: 'Aktif / Web',
        description: 'Belirtilen yola kimlik bilgisi OLMADAN tek bir GET isteği yapar; 2xx, 401/403 veya login yönlendirmesi durumunu sınıflandırır.',
        mitre: ['T1595.002'],
        required_action: 'vuln', tab: 'xss', default_port: 80,
        params: { scheme: 'http | https', port: '1-65535', path: 'yalnızca yol (varsayılan /)', timeout: '1-10 sn (varsayılan 5)' },
        safe_note: 'Tek istek; parola/çerez/Authorization başlığı gönderilmez, giriş denemesi veya brute-force yapılmaz; gövde saklanmaz.',
        false_positive_note: '2xx yanıtı herkese açık sayfa veya önbellek/CDN yanıtı olabilir; 401/403 ise uç noktanın var olduğunu gösterebilir. Tek yol/tek istek yeterli kanıt değildir.'
      },
      'xss_reflection_check' => {
        id: 'xss_reflection_check', name: 'Zararsız XSS Yansıma Kontrolü',
        category: 'Aktif / Web',
        description: 'Hedef URL’deki parametrelere benzersiz ve zararsız bir işaretleyici (<nxNNNN>) gönderir; işaretleyicinin yanıtta ham/kodlanmış dönüp dönmediğini raporlar.',
        mitre: ['T1595.002', 'T1190'],
        required_action: 'vuln', tab: 'xss', default_port: 80,
        params: { scheme: 'http | https', port: '1-65535', path: 'yalnızca yol (varsayılan /)', query_params: 'virgülle ayrılmış parametre adları (en fazla 12)', timeout: '1-10 sn (varsayılan 8)' },
        safe_note: 'Script, olay tetikleyici veya tarayıcı çalıştırma yoktur; form gönderilmez, oturum açılmaz, yalnızca işaretleyici yansıması gözlenir. “Yansıma yok” tek başına güvenli hüküm değildir.',
        false_positive_note: 'Ham yansıma tek başına çalıştırılabilir XSS kanıtı değildir; istemci tarafı filtreleme/bağlam ve CSP etkisi manuel doğrulanmalıdır. “Yansıma yok” diğer parametre/yol veya JSON isteklerinde güvenlik garantisi değildir.'
      },
      'tls_configuration_audit' => {
        id: 'tls_configuration_audit', name: 'TLS Yapılandırma Denetimi',
        category: 'Aktif / TLS',
        description: 'Hedefin TLS portuna tek el sıkışma yapar; uzlaşılan protokol/şifre paketini, sertifika konusu/düzenleyicisini, SAN, geçerlilik tarihleri, anahtar boyutu, hostname uyumu ve imza algoritmasını gerçek veriyle değerlendirir.',
        mitre: ['T1595.002', 'T1596.003'],
        required_action: 'vuln', tab: 'http', default_port: 443,
        params: { port: '1-65535 (varsayılan 443)', timeout: '1-10 sn (varsayılan 5)' },
        safe_note: 'Yalnızca TLS el sıkışması ve sertifika meta verisi okunur; uygulama verisi gönderilmez, protokol zorlanmaz, sertifika zinciri doğrulanmaz. Eski protokol taraması yapılmaz.',
        false_positive_note: 'Ortadaki vekil/CDN sertifikası veya SNI olmadan alınan sertifika yanıltıcı olabilir. Yalnızca uzlaşılan tek protokol gözlendi; desteklenen diğer eski protokoller bu denetimle taranmaz. İstemci saati yanlışsa süre hesapları sapabilir.'
      }
    }.freeze

    WORKFLOW = [
      { step: 1, title: 'Kapsam, yetki ve onay', actions: [], tab: 'authz',
        detail: 'Hedefin AuthzScope kapsamında olduğunu ve yazılı test iznini doğrulayın; consent + authorized işaretleyin. Kapsam dışı hedef fail-closed reddedilir.' },
      { step: 2, title: 'Yönetim yüzeyi doğrulaması', actions: ['admin_surface_probe'], tab: 'remoteadmin',
        detail: 'Yönetim portlarında yalnızca TCP erişilebilirliği ve pasif banner okuyarak maruz kalan yüzeyi doğrulayın; kimlik denemesi yapmayın.' },
      { step: 3, title: 'HTTP metot, başlık ve TLS doğrulaması', actions: ['http_methods_audit', 'security_header_audit', 'tls_configuration_audit'], tab: 'http',
        detail: 'OPTIONS izinlerini, güvenlik başlığı/çerez bayraklarını ve TLS el sıkışması/sertifika yapılandırmasını tek istekle belgeleyin.' },
      { step: 4, title: 'Kimlik sınırı ve yansıma kontrolü', actions: ['auth_boundary_probe', 'xss_reflection_check'], tab: 'xss',
        detail: 'Kimliksiz erişim sınırını gözleyin ve zararsız işaretleyiciyle yansıma kontrolü yapın; yazma/istismar denemesi yapmayın.' },
      { step: 5, title: 'Bulguları raporla ve sınırları koru', actions: [], tab: 'report',
        detail: 'Yalnızca tamamlanan gerçek yanıtlar kanıt havuzuna girer. Kimlik bilgisi toplama, brute-force, kalıcılık, veri sızdırma ve hizmet kesintisi bu tabanın kapsamı dışındadır.' }
    ].freeze

    class << self
      def status(default_target: DEFAULT_TARGET, authorized_targets: [])
        {
          status: 'ok',
          engine: 'attack_base',
          simulated: false,
          real_execution: true,
          safe_mode: true,
          non_destructive: true,
          default_target: default_target.to_s,
          authorized_targets: Array(authorized_targets).map(&:to_s),
          action_count: ACTIONS.length,
          actions: ACTIONS.values.map { |a| public_action(a) },
          workflow: WORKFLOW,
          consent_required: true,
          scope_action: 'vuln',
          blocked_hosts: BLOCKED_HOSTS,
          blocked_ips: BLOCKED_IPS,
          forbidden_capabilities: ['credential_bruteforce', 'phishing', 'session_theft', 'malware', 'persistence',
                                   'data_exfiltration', 'destructive_actions', 'real_exploit'],
          note: 'Saldırı Tabanı yalnızca consent=true + authorized=true ve AuthzScope vuln kapsamındaki hedefte gerçek, zararsız doğrulama çalıştırır; sahte sonuç üretmez.'
        }
      end

      def playbook
        {
          status: 'ok',
          engine: 'attack_base',
          simulated: false,
          safe_mode: true,
          non_destructive: true,
          workflow: WORKFLOW,
          actions: ACTIONS.values.map { |a| public_action(a) },
          note: 'Bu iş akışı statik rehberdir; ağa çıkmaz. Gerçek çalıştırma POST /api/attack/run ile consent + authorized + kapsam kapısından geçer.'
        }
      end

      def run(action:, target:, consent:, authorized:, params: {}, scope_check: nil, audit: nil)
        action_key = action.to_s
        host = target.to_s.strip

        unless truthy?(consent) && truthy?(authorized)
          result = denied('consent_required', 'consent=true ve authorized=true zorunludur', host)
          audit_attempt(audit, action_key, host, result)
          return result
        end

        meta = ACTIONS[action_key]
        unless meta
          result = error('unknown_action', "bilinmeyen saldırı doğrulama adımı: #{action_key}", host)
          audit_attempt(audit, action_key, host, result)
          return result
        end

        unless valid_target?(host)
          result = error('invalid_target', 'geçerli bir IP/hostname girin', host)
          audit_attempt(audit, action_key, host, result)
          return result
        end

        if blocked_target?(host)
          result = denied('target_blocked', 'link-local/cloud metadata hedefleri engellenir', host)
          audit_attempt(audit, action_key, host, result)
          return result
        end

        unless scope_allowed?(scope_check, host, meta[:required_action])
          result = denied('target_out_of_scope', "hedef #{meta[:required_action]} kapsamında yetkili değil", host)
          audit_attempt(audit, action_key, host, result)
          return result
        end

        started_at = Time.now.utc.iso8601
        data = execute(action_key, host, normalize_params(params))
        status = %w[completed ok].include?(data[:status].to_s) ? 'completed' : 'error'
        assessment = status == 'completed' ? evidence_assessment(action_key, host, data) : no_evidence_assessment
        result = data.merge(
          status: status,
          engine: 'attack_base',
          action: action_key,
          action_name: meta[:name],
          category: meta[:category],
          target: host,
          mitre: meta[:mitre],
          required_action: meta[:required_action],
          scope_authorized: true,
          consent_recorded: true,
          simulated: false,
          safe_mode: true,
          non_destructive: true,
          real_execution: status == 'completed',
          started_at: started_at,
          completed_at: Time.now.utc.iso8601,
          note: meta[:safe_note]
        ).merge(assessment)
        audit_attempt(audit, action_key, host, result)
        result
      rescue StandardError => e
        result = error('attack_base_error', "#{e.class}: #{e.message.to_s[0, 160]}", target)
        audit_attempt(audit, action_key, target, result)
        result
      end

      def public_action(a)
        {
          id: a[:id], name: a[:name], category: a[:category],
          description: a[:description], mitre: a[:mitre],
          required_action: a[:required_action], tab: a[:tab],
          default_port: a[:default_port], params: a[:params], safe_note: a[:safe_note],
          false_positive_note: a[:false_positive_note]
        }
      end

      def valid_target?(value)
        t = value.to_s.strip
        return false if t.empty? || t.length > 253 || t.match?(/[\s\x00-\x1f\x7f]/)
        begin
          IPAddr.new(t)
          true
        rescue IPAddr::InvalidAddressError
          t.match?(/\A[a-zA-Z0-9]([a-zA-Z0-9.\-]{0,251}[a-zA-Z0-9])?\z/)
        end
      end

      def blocked_target?(value)
        t = value.to_s.strip.downcase
        return true if BLOCKED_HOSTS.include?(t) || BLOCKED_IPS.include?(t)
        candidate = if t.start_with?('::ffff:') && t.include?('.')
                      t.sub(/\A::ffff:/, '')
                    else
                      t
                    end
        ip = IPAddr.new(candidate)
        ip.link_local? || (ip.ipv4? && (ip.to_s == '0.0.0.0' || ip.to_s == '255.255.255.255')) ||
          (ip.ipv6? && ip.to_s == '::')
      rescue IPAddr::InvalidAddressError
        false
      end

      def truthy?(value)
        v = value.is_a?(String) ? value.strip.downcase : value
        TRUTHY.include?(v)
      end

      private

      def denied(reason, detail, target)
        d = utf8(detail)
        { status: 'denied', reason: reason, error: utf8(reason), detail: d,
          target: utf8(target), simulated: false, safe_mode: true,
          non_destructive: true, real_execution: false }.merge(no_evidence_assessment)
      end

      def error(reason, detail, target)
        d = utf8(detail)
        { status: 'error', reason: reason, error: reasons_or(reason, d),
          detail: d, target: utf8(target), simulated: false, safe_mode: true,
          non_destructive: true, real_execution: false }.merge(no_evidence_assessment)
      end

      def no_evidence_assessment
        {
          confidence: 'none',
          manual_verification_required: true,
          false_positive_notes: ['Gerçek yanıt alınmadı; ret/hata kaydı bulgu veya yanlış pozitif değerlendirmesine girmez.'],
          evidence_quality: { level: 'none', basis: 'no_response', limitations: ['Tamamlanmış gerçek yanıt yok.'] }
        }
      end

      # Tamamlanan gerçek yanıt için güven düzeyi, manuel doğrulama ve yanlış
      # pozitif ayrımı notları. Gözlenen yanıtın sınırlarını açıkça belirtir.
      def evidence_assessment(action_key, host, data)
        notes = []
        limitations = []
        manual = true
        confidence = 'medium'
        level = 'medium'
        basis = 'real_response'

        case action_key.to_s
        when 'admin_surface_probe'
          scanned = data[:scanned_ports].to_i
          filtered = data[:filtered_count].to_i
          opened = data[:open_count].to_i
          if opened.zero? || (filtered.positive? && scanned.positive? && filtered >= scanned / 2)
            confidence = 'low'; level = 'low'
          elsif filtered.positive?
            confidence = 'medium'; level = 'medium'
          else
            confidence = 'high'; level = 'high'
          end
          notes << 'Güvenlik duvarı/ACL veya oran sınırı portları closed/filtered gösterebilir; kapalı görünen port engellendi demek değildir.'
          notes << 'Açık port yönetim erişimi veya zafiyet kanıtı değildir; banner yoksa servis kimliği doğrulanmamıştır.'
          notes << 'NAT/ters vekil farklı bir servisi aynı portta gösterebilir.'
          limitations << "#{filtered} port filtered/timeout döndü." if filtered.positive?
          limitations << 'Pasif banner okundu; kimlik doğrulaması veya servis komutu gönderilmedi.'
          limitations << 'Hiç açık yönetim portu görülmedi; hedef erişilebilir olmayabilir.' if opened.zero?
          basis = 'tcp_connect_banner'
        when 'http_methods_audit'
          code = data[:http_status].to_i
          allow = Array(data[:allow_methods])
          if code.zero? || code >= 400 || allow.empty?
            confidence = 'low'; level = 'low'
          else
            confidence = 'medium'; level = 'medium'
          end
          notes << 'Ters vekil/CDN OPTIONS isteğini farklı yanıtlayabilir veya Allow başlığını gizleyebilir.'
          notes << 'Allow listesinde görünen metot fiilen kabul ediliyor/güvenli demek değildir; yazma metodu denenmedi.'
          limitations << 'Yanıt gövdesi ve diğer metotlar denenmedi.'
          limitations << 'Status/Allow gözlenmedi; OPTIONS desteklenmiyor veya engellenmiş olabilir.' if allow.empty? || code >= 400
          basis = 'http_options'
        when 'security_header_audit'
          code = data[:http_status].to_i
          headers = data[:headers].is_a?(Hash) ? data[:headers] : {}
          if code.zero? || code >= 400 || headers.empty?
            confidence = 'low'; level = 'low'
          else
            confidence = 'medium'; level = 'medium'
          end
          notes << 'Başlıklar ters vekil/CDN tarafından eklenebilir; tek yol/tek yanıt tüm uygulamayı temsil etmez.'
          notes << 'Set-Cookie bayrakları yalnızca bu yanıtta gözlenen çerezler içindir; oturum çerezi olmayabilir.'
          notes << 'HTTP üzerinden alınan yanıtta HSTS yokluğu beklenen davranıştır; HTTPS uç noktası ayrıca doğrulanmalıdır.'
          limitations << 'Yanıt gövdesi saklanmadı; yalnızca whitelist başlıklar kaydedildi.'
          limitations << "HTTP durum kodu #{code}; hata sayfası olabilir." if code >= 400
          basis = 'http_get_headers'
        when 'auth_boundary_probe'
          code = data[:http_status].to_i
          if code.zero? || code >= 400
            confidence = 'low'; level = 'low'
          else
            confidence = 'medium'; level = 'medium'
          end
          notes << '2xx yanıtı herkese açık sayfa veya CDN önbelleği olabilir; kimlik doğrulama atlatıldığı anlamına gelmez.'
          notes << '401/403 yanıtı yolun varlığını gösterebilir; 3xx yönlendirmesi login veya başka bir sayfaya olabilir, hedef takip edilmedi.'
          notes << 'Tek yol ve tek istek yeterli kanıt değildir; farklı roller/yollar manuel doğrulanmalıdır.'
          limitations << 'Parola, çerez veya Authorization başlığı gönderilmedi.'
          limitations << "HTTP durum kodu #{code}; gövde saklanmadı." if code.positive?
          basis = 'http_get_auth_boundary'
        when 'xss_reflection_check'
          findings = Array(data[:findings])
          summary = data[:summary].is_a?(Hash) ? data[:summary] : {}
          raw_hits = findings.count { |f| f[:state].to_s == 'reflected_raw' }
          errors = summary[:errors].to_i
          if errors.positive? && errors >= summary[:tested].to_i
            confidence = 'low'; level = 'low'
          elsif raw_hits.positive?
            confidence = 'medium'; level = 'medium'
          else
            confidence = 'medium'; level = 'medium'
          end
          notes << 'Ham yansıma çalıştırılabilir XSS kanıtı değildir; bağlam, tarayıcı kodlaması ve CSP manuel doğrulanmalıdır.'
          notes << '“Yansıma yok” diğer parametreler, JSON uç noktaları veya farklı içerik türleri için güvenlik garantisi değildir.'
          notes << 'WAF/CDN istekleri engelleyip ölçümü bozabilir.'
          limitations << 'Yalnızca verilen parametrelerde zararsız işaretleyici denendi; script/olay çalıştırılmadı.'
          limitations << "#{errors} probe hata döndürdü." if errors.positive?
          limitations << 'Yanıt gövdesi saklanmadı; yalnızca yansıma durumu kaydedildi.'
          basis = 'marker_reflection'
        when 'tls_configuration_audit'
          findings = Array(data[:findings])
          high = findings.any? { |f| f[:severity].to_s == 'high' }
          proto = data[:protocol].to_s
          weak_proto = proto.match?(/\A(?:SSLv\d*|TLSv1(?:\.0|\.1)?)\z/i)
          if high || weak_proto || findings.any? { |f| f[:severity].to_s == 'medium' }
            confidence = 'high'; level = 'high'
          else
            confidence = 'medium'; level = 'medium'
          end
          notes << 'Sertifika zinciri doğrulanmadı (VERIFY_NONE); yalnızca gözlenen sertifika ve uzlaşılan protokol değerlendirildi.'
          notes << 'Ters vekil/CDN veya SNI olmaması sertifika/konu uyumunu ve protokolü etkileyebilir.'
          notes << 'Yalnızca tek el sıkışma yapıldı; desteklenen eski protokoller/şifre paketleri taranmadı.'
          notes << 'İstemci saati yanlışsa gün sayısı/süre dolumu yanıltıcı olabilir.'
          limitations << 'Sertifika zinciri doğrulanmadı (chain_verified:false).'
          limitations << 'Desteklenen protokol kümesi taranmadı; yalnızca uzlaşılan protokol görüldü.'
          limitations << 'Uygulama verisi gönderilmedi; sunucu TLS yapılandırması diğer portlarda farklı olabilir.'
          basis = 'tls_handshake_cert'
        else
          notes << 'Yanıt yorumu yanlış pozitif için manuel doğrulama gerektirir.'
          limitations << 'Bilinmeyen doğrulama adımı.'
        end

        {
          confidence: confidence,
          manual_verification_required: manual,
          false_positive_notes: notes.uniq.first(8),
          evidence_quality: {
            level: level,
            basis: basis,
            limitations: limitations.uniq.first(6)
          }
        }
      end

      def reasons_or(reason, detail)
        d = utf8(detail)
        d.empty? ? utf8(reason) : "#{reason}: #{d}"
      end

      def utf8(value, limit = 400)
        s = value.to_s.dup
        unless s.encoding == Encoding::UTF_8
          begin
            s = s.encode('UTF-8', invalid: :replace, undef: :replace, replace: '?')
          rescue EncodingError
            s.force_encoding('UTF-8')
          end
        end
        s = s.scrub('?') unless s.valid_encoding?
        s[0, limit]
      end

      def scope_allowed?(scope_check, target, action)
        return false unless scope_check.respond_to?(:call)
        result = scope_check.call(target, action)
        result = result[0] if result.is_a?(Array)
        result == true
      rescue StandardError
        false
      end

      def notify_audit(audit, payload)
        return unless audit.respond_to?(:call)
        audit.call(payload)
      rescue StandardError
        nil
      end

      def audit_attempt(audit, action_key, host, result)
        payload = {
          action: 'attack_base_run', target: host.to_s,
          result: {
            attack_action: action_key,
            status: (result[:status] || result['status']).to_s,
            reason: result[:reason],
            mitre: result[:mitre]
          }.compact
        }
        notify_audit(audit, payload)
      end

      def normalize_params(params)
        return {} unless params.is_a?(Hash)
        params.each_with_object({}) { |(k, v), out| out[k.to_s] = v }
      end

      def execute(action_key, host, params)
        case action_key
        when 'admin_surface_probe' then admin_surface_probe(host, params)
        when 'http_methods_audit' then http_methods_audit(host, params)
        when 'security_header_audit' then security_header_audit(host, params)
        when 'auth_boundary_probe' then auth_boundary_probe(host, params)
        when 'xss_reflection_check' then xss_reflection_check(host, params)
        when 'tls_configuration_audit' then tls_configuration_audit(host, params)
        else error('unknown_action', action_key, host)
        end
      end

      # ── Yönetim yüzeyi (AdminSurface) ─────────────────────────────
      def admin_surface_probe(host, params)
        timeout = clamp_num(params['timeout'], 1.5, 0.5, 3.0)
        ports = params['ports']
        raw = if ports.is_a?(Array)
                ports
              elsif ports.to_s.strip.empty?
                nil
              else
                ports.to_s
              end
        result = AdminSurface.scan(host, ports: raw, timeout: timeout)
        return error('admin_surface_failed', result[:message] || result[:error].to_s, host) unless result[:status] == 'ok'

        result.merge(status: 'completed', engine: 'attack_base_admin_surface', attack_action: 'admin_surface_probe')
      rescue StandardError => e
        error('admin_surface_failed', "#{e.class}: #{e.message.to_s[0, 160]}", host)
      end

      # ── HTTP OPTIONS ──────────────────────────────────────────────
      def http_methods_audit(host, params)
        ctx = http_context(host, params)
        return ctx if ctx[:status] == 'error'

        result = with_http(ctx, timeout: ctx[:timeout]) do |http|
          req = Net::HTTP::Options.new(ctx[:path])
          req['User-Agent'] = 'NetAnalyzer-AttackBase/1.0 (safe OPTIONS audit)'
          req['Accept'] = '*/*'
          res = http.request(req)
          allow = utf8(res['allow'].to_s, 400).split(/\s*,\s*/).reject(&:empty?).first(30)
          methods = allow.map { |m| utf8(m, 30).upcase }.uniq
          {
            status: 'completed',
            url: ctx[:url],
            scheme: ctx[:scheme], host: host, port: ctx[:port], path: ctx[:path],
            http_status: res.code.to_i,
            allow_methods: methods,
            allow_header_present: !allow.empty?,
            methods_count: methods.length,
            trace_sent: false,
            connect_sent: false,
            body_sent: false,
            body_stored: false,
            note: allow.empty? ? 'Sunucu Allow başlığı döndürmedi; metot listesi çıkarılamadı, sahte liste üretilmedi.' : 'Allow başlığı gerçek OPTIONS yanıtından okundu; TRACE/CONNECT veya yazma isteği gönderilmedi.'
          }
        end
        result.is_a?(Hash) && result[:status] == 'completed' ? result : error('http_options_failed', result[:detail] || result[:error].to_s, host)
      end

      # ── Güvenlik başlıkları / çerez bayrakları ───────────────────
      def security_header_audit(host, params)
        ctx = http_context(host, params)
        return ctx if ctx[:status] == 'error'

        result = with_http(ctx, timeout: ctx[:timeout]) do |http|
          req = Net::HTTP::Get.new(ctx[:path])
          req['User-Agent'] = 'NetAnalyzer-AttackBase/1.0 (safe header audit)'
          req['Accept'] = 'text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.5'
          res = http.request(req)
          headers = {}
          res.each_header do |key, value|
            k = key.to_s.downcase
            headers[k] = utf8(value, 300) if HTTP_HEADER_WHITELIST.include?(k)
          end
          cookies = Array(res.get_fields('set-cookie')).first(20).map { |c| cookie_flags(utf8(c, 600)) }
          checks = security_header_checks(headers, ctx[:scheme])
          score = checks.count { |c| c[:present] }
          server_name = utf8(res['server'].to_s, 160)
          {
            status: 'completed',
            url: ctx[:url],
            scheme: ctx[:scheme], host: host, port: ctx[:port], path: ctx[:path],
            http_status: res.code.to_i,
            headers: headers,
            server: server_name.empty? ? nil : server_name,
            cookie_count: cookies.length,
            cookies: cookies,
            checks: checks,
            checks_total: checks.length,
            checks_passed: score,
            score: (checks.empty? ? 0 : (score * 100.0 / checks.length).round(1)),
            body_stored: false,
            note: 'Tek salt-okunur GET isteği; yanıt gövdesi kaydedilmedi. Başlık yokluğu tek başına sömürülebilirlik kanıtı değildir.'
          }.compact
        end
        result.is_a?(Hash) && result[:status] == 'completed' ? result : error('http_header_audit_failed', result[:detail] || result[:error].to_s, host)
      end

      # ── Kimlik sınırı (tek istek, kimlik bilgisi yok) ────────────
      def auth_boundary_probe(host, params)
        ctx = http_context(host, params)
        return ctx if ctx[:status] == 'error'

        result = with_http(ctx, timeout: ctx[:timeout]) do |http|
          req = Net::HTTP::Get.new(ctx[:path])
          req['User-Agent'] = 'NetAnalyzer-AttackBase/1.0 (safe auth boundary probe)'
          req['Accept'] = 'text/html,application/xhtml+xml,*/*;q=0.5'
          res = http.request(req)
          code = res.code.to_i
          location = utf8(res['location'].to_s, 300)
          classification = if [401, 403, 407].include?(code)
                             'auth_challenge'
                           elsif code.between?(300, 399)
                             location.match?(/login|signin|sign-in|auth|sso|oauth/i) ? 'redirect_to_login' : 'redirect_other'
                           elsif code.between?(200, 299)
                             'public_success'
                           else
                             'other'
                           end
          {
            status: 'completed',
            url: ctx[:url],
            scheme: ctx[:scheme], host: host, port: ctx[:port], path: ctx[:path],
            http_status: code,
            classification: classification,
            location: location.empty? ? nil : location,
            credentials_sent: false,
            auth_attempted: false,
            requests_sent: 1,
            body_stored: false,
            note: classification == 'public_success' ? 'Kimlik bilgisi gönderilmeden 2xx yanıt alındı; bu yolun herkese açık olup olmadığı iş kuralına göre değerlendirilmelidir.' : 'Tek kimliksiz GET isteği; giriş denemesi, parola veya çerez gönderilmedi.',
            verdict: {
              'auth_challenge' => 'kimlik_gerekli',
              'redirect_to_login' => 'giris_yonlendirmesi',
              'redirect_other' => 'baska_yonlendirme',
              'public_success' => 'kimliksiz_erisim',
              'other' => 'siniflandirilamadi'
            }[classification]
          }.compact
        end
        result.is_a?(Hash) && result[:status] == 'completed' ? result : error('auth_boundary_failed', result[:detail] || result[:error].to_s, host)
      end

      # ── XSS yansıma (zararsız işaretleyici) ──────────────────────
      def xss_reflection_check(host, params)
        ctx = http_context(host, params)
        return ctx if ctx[:status] == 'error'

        timeout = ctx[:timeout]
        return error('xss_reflection_failed', 'TCP bağlantı zaman aşımı veya reddedildi', host) unless tcp_reachable?(ctx[:host], ctx[:port], timeout)
        raw_params = params['query_params'] || params['params']
        list = if raw_params.is_a?(Array)
                 raw_params.map(&:to_s)
               else
                 raw_params.to_s.split(/[,\s]+/)
               end
        result = XssReflect.test(ctx[:url], params: list, timeout: timeout)
        return error('xss_reflection_failed', result[:message] || result[:error].to_s, host) unless result[:status] == 'ok'
        summary = result[:summary].is_a?(Hash) ? result[:summary] : {}
        if summary[:tested].to_i.positive? && summary[:errors].to_i >= summary[:tested].to_i
          first_error = Array(result[:findings]).map { |f| f[:error] }.compact.first.to_s
          return error('xss_reflection_failed', "tüm yansıma istekleri başarısız: #{first_error[0, 140]}", host)
        end

        result.merge(
          status: 'completed',
          engine: 'attack_base_xss_reflect',
          attack_action: 'xss_reflection_check',
          target: host,
          payload_executed: false,
          non_destructive: true
        )
      rescue StandardError => e
        error('xss_reflection_failed', "#{e.class}: #{e.message.to_s[0, 160]}", host)
      end

      # ── HTTP yardımcıları ─────────────────────────────────────────
      # ── TLS yapılandırma denetimi (tek el sıkışma) ────────────────
      def tls_configuration_audit(host, params)
        port = clamp_port(params['port'], 443)
        timeout = clamp_num(params['timeout'], 5.0, 1.0, 10.0)
        sock = nil
        ssl = nil
        begin
          sock = Socket.tcp(host, port, connect_timeout: timeout)
          ctx = OpenSSL::SSL::SSLContext.new
          ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE
          ssl = OpenSSL::SSL::SSLSocket.new(sock, ctx)
          ssl.hostname = host if ssl.respond_to?(:hostname=) && !ip_literal?(host)
          ssl.sync_close = false
          Timeout.timeout(timeout * 2 + 1) { ssl.connect }
          cert = ssl.peer_cert
          protocol = ssl.ssl_version.to_s
          cipher = ssl.cipher.is_a?(Array) ? ssl.cipher : [ssl.cipher].compact
          cipher_name = cipher[0].to_s
          cipher_bits = cipher[2].to_i
          findings = []
          cert_info = nil
          if cert
            not_before = cert.not_before
            not_after = cert.not_after
            now = Time.now.utc
            days = ((not_after - now) / 86_400.0).floor
            san = begin
              ext = cert.extensions.find { |e| e.oid == 'subjectAltName' }
              ext ? ext.value.to_s.split(/,\s*/).map { |v| utf8(v, 200) }.first(50) : []
            rescue StandardError
              []
            end
            key = cert.public_key
            key_bits = key.respond_to?(:n) ? key.n.num_bits : nil
            hostname_match = begin
              OpenSSL::SSL.verify_certificate_identity(cert, host.to_s)
            rescue StandardError
              nil
            end
            self_signed = cert.subject.to_s == cert.issuer.to_s
            seq = cert.serial.to_s
            cert_info = {
              subject: utf8(cert.subject.to_s, 300),
              issuer: utf8(cert.issuer.to_s, 300),
              serial: utf8(seq, 80),
              not_before: utf8(not_before.utc.iso8601, 40),
              not_after: utf8(not_after.utc.iso8601, 40),
              days_remaining: days,
              expired: now > not_after,
              not_yet_valid: now < not_before,
              san: san,
              key_type: key.class.name.split('::').last,
              key_bits: key_bits,
              signature_algorithm: begin
                cert.signature_algorithm.to_s
              rescue StandardError
                nil
              end,
              hostname_match: hostname_match,
              self_signed: self_signed,
              chain_verified: false
            }
            if now > not_after
              findings << { id: :cert_expired, severity: 'high', title: 'Sertifika süresi dolmuş',
                            detail: "Sertifika #{utf8(not_after.utc.iso8601, 40)} tarihinde sona ermiş." }
            elsif days < 30
              findings << { id: :cert_expiring_soon, severity: 'medium', title: 'Sertifika 30 gün içinde sona eriyor',
                            detail: "Kalan süre #{days} gün." }
            end
            if now < not_before
              findings << { id: :cert_not_yet_valid, severity: 'medium', title: 'Sertifika henüz geçerli değil',
                            detail: "Geçerlilik başlangıcı #{utf8(not_before.utc.iso8601, 40)}." }
            end
            if self_signed
              findings << { id: :self_signed_cert, severity: 'high', title: 'Kendinden imzalı sertifika',
                            detail: 'Sertifika konusu ve düzenleyicisi aynı.' }
            end
            if hostname_match == false
              findings << { id: :hostname_mismatch, severity: 'medium', title: 'Sertifika hedefle eşleşmiyor',
                            detail: "Sertifika SAN/CN değerleri #{host} ile eşleşmedi." }
            end
            if key_bits && key_bits.to_i.positive? && key_bits.to_i < 2048 && key.is_a?(OpenSSL::PKey::RSA)
              findings << { id: :weak_rsa_key, severity: 'high', title: 'Zayıf RSA anahtar boyutu',
                            detail: "RSA anahtarı #{key_bits} bit (<2048)." }
            end
          end
          if protocol.match?(/\A(?:SSLv\d*|TLSv1(?:\.0|\.1)?)\z/i)
            findings << { id: :weak_protocol, severity: 'high', title: 'Eski/zayıf TLS protokolü uzlaşıldı',
                          detail: "Uzlaşılan protokol: #{utf8(protocol, 40)}." }
          end
          if cipher_name.match?(/RC4|3DES|DES|NULL|MD5|EXPORT/i) || (cipher_bits.positive? && cipher_bits < 128)
            findings << { id: :weak_cipher, severity: 'high', title: 'Zayıf şifre paketi',
                          detail: "#{utf8(cipher_name, 80)} (#{cipher_bits} bit)." }
          end
          findings << { id: :chain_not_verified, severity: 'info', title: 'Sertifika zinciri doğrulanmadı',
                        detail: 'Bu denetim VERIFY_NONE kullanır; zincir/hostname doğrulaması ayrı araçla yapılmalıdır.' }
          {
            status: 'completed',
            host: host, port: port,
            protocol: utf8(protocol, 40),
            cipher: { name: utf8(cipher_name, 120), bits: cipher_bits, protocol: utf8(protocol, 40) },
            certificate: cert_info,
            handshake_ok: true,
            app_data_sent: false,
            hostname_verified: false,
            chain_verified: false,
            legacy_protocol_probe: false,
            findings: findings,
            summary: {
              high: findings.count { |f| f[:severity] == 'high' },
              medium: findings.count { |f| f[:severity] == 'medium' },
              info: findings.count { |f| f[:severity] == 'info' }
            },
            compliance_decision: 'not_evaluated',
            note: 'Yalnızca tek TLS el sıkışması; uygulama verisi gönderilmedi, eski protokoller zorlanmadı, sertifika zinciri doğrulanmadı.'
          }
        rescue OpenSSL::SSL::SSLError => e
          error('tls_handshake_failed', "#{e.class}: #{e.message.to_s[0, 160]}", host)
        rescue Timeout::Error, Errno::ECONNREFUSED, Errno::EHOSTUNREACH, Errno::ENETUNREACH,
               SocketError, IO::TimeoutError, SystemCallError => e
          error('tls_connection_failed', "#{e.class}: #{e.message.to_s[0, 160]}", host)
        ensure
          begin
            ssl&.close
          rescue StandardError
            nil
          end
          begin
            sock&.close
          rescue StandardError
            nil
          end
        end
      rescue StandardError => e
        error('tls_audit_failed', "#{e.class}: #{e.message.to_s[0, 160]}", host)
      end

      def ip_literal?(value)
        IPAddr.new(value.to_s.strip)
        true
      rescue IPAddr::InvalidAddressError
        false
      end

      def http_context(host, params)
        scheme = (params['scheme'] || 'http').to_s.strip.downcase
        return error('invalid_scheme', 'scheme http veya https olmalı', host) unless %w[http https].include?(scheme)
        port = clamp_port(params['port'], scheme == 'https' ? 443 : 80)
        path = normalize_path(params['path'])
        timeout = clamp_num(params['timeout'], 5.0, 1.0, 10.0)
        {
          status: 'ok', scheme: scheme, host: host, port: port, path: path,
          timeout: timeout, url: build_url(scheme, host, port, path)
        }
      end

      def with_http(ctx, timeout:)
        probe = begin
          s = Socket.tcp(ctx[:host], ctx[:port], connect_timeout: timeout)
          s.close rescue nil
          nil
        rescue Timeout::Error, Errno::ETIMEDOUT, Errno::ECONNREFUSED, Errno::EHOSTUNREACH,
               Errno::ENETUNREACH, SocketError, IO::TimeoutError, SystemCallError => e
          e
        end
        if probe
          return { status: 'error', reason: 'http_request_failed', detail: "#{probe.class}: #{probe.message.to_s[0, 160]}" }
        end

        http = Net::HTTP.new(ctx[:host], ctx[:port])
        http.use_ssl = (ctx[:scheme] == 'https')
        http.verify_mode = OpenSSL::SSL::VERIFY_NONE
        http.open_timeout = timeout
        http.read_timeout = timeout
        Timeout.timeout(timeout * 2 + 1) do
          http.start { |h| return yield(h) }
        end
      rescue OpenSSL::SSL::SSLError => e
        { status: 'error', reason: 'tls_handshake_failed', detail: "#{e.class}: #{e.message.to_s[0, 160]}" }
      rescue Timeout::Error, Errno::ECONNREFUSED, Errno::EHOSTUNREACH, Errno::ENETUNREACH,
             SocketError, Net::OpenTimeout, Net::ReadTimeout, EOFError => e
        { status: 'error', reason: 'http_request_failed', detail: "#{e.class}: #{e.message.to_s[0, 160]}" }
      rescue StandardError => e
        { status: 'error', reason: 'http_request_failed', detail: "#{e.class}: #{e.message.to_s[0, 160]}" }
      end

      def security_header_checks(headers, scheme)
        checks = [
          { header: 'strict-transport-security', present: headers.key?('strict-transport-security'), label: 'HSTS' },
          { header: 'x-frame-options', present: headers.key?('x-frame-options') || headers.key?('content-security-policy'), label: 'Clickjacking koruması' },
          { header: 'content-security-policy', present: headers.key?('content-security-policy'), label: 'CSP' },
          { header: 'x-content-type-options', present: headers['x-content-type-options'].to_s.downcase.include?('nosniff'), label: 'X-Content-Type-Options: nosniff' },
          { header: 'referrer-policy', present: headers.key?('referrer-policy'), label: 'Referrer-Policy' },
          { header: 'permissions-policy', present: headers.key?('permissions-policy'), label: 'Permissions-Policy' }
        ]
        if scheme == 'http'
          checks.unshift({ header: 'strict-transport-security', present: false, label: 'HTTPS (HSTS için önkoşul)' })
        end
        checks
      end

      def cookie_flags(raw)
        clean = utf8(raw, 600)
        parts = clean.split(';').map(&:strip)
        first = parts.shift.to_s
        name = utf8(first.split('=', 2).first.to_s, 80)
        flags = parts.map { |p| p.split('=', 2).first.to_s.downcase }
        same_site = utf8(parts.find { |p| p.downcase.start_with?('samesite=') }.to_s.split('=', 2)[1].to_s, 20)
        {
          name: name,
          httponly: flags.include?('httponly'),
          secure: flags.include?('secure'),
          samesite: same_site.empty? ? nil : same_site,
          has_samesite: !same_site.empty?
        }
      end

      # ── Yardımcılar ───────────────────────────────────────────────
      def clamp_num(value, default, min, max)
        num = value.nil? || value.to_s.strip.empty? ? default : value.to_f
        return default if num.nan? || num.infinite?
        num.clamp(min, max)
      end

      def clamp_port(value, default)
        num = value.to_s.strip.empty? ? default : value.to_i
        num.between?(1, 65_535) ? num : default
      end

      def tcp_reachable?(host, port, timeout)
        sock = Socket.tcp(host, port, connect_timeout: timeout)
        sock.close rescue nil
        true
      rescue Timeout::Error, Errno::ETIMEDOUT, Errno::ECONNREFUSED, Errno::EHOSTUNREACH,
             Errno::ENETUNREACH, SocketError, IO::TimeoutError, SystemCallError
        false
      end

      def normalize_path(value)
        path = value.to_s.strip
        return '/' if path.empty?
        return '/' unless path.start_with?('/') && !path.match?(/[\r\n\x00]/) && path.length <= 512
        path
      end

      def build_url(scheme, host, port, path)
        h = host.include?(':') && !host.start_with?('[') ? "[#{host}]" : host
        default_port = scheme == 'https' ? 443 : 80
        port_part = port == default_port ? '' : ":#{port}"
        "#{scheme}://#{h}#{port_part}#{path}"
      end
    end
  end
end
