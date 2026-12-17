# encoding: UTF-8
# lib/network_analyzer/attack_drill.rb
# Saldırı Zinciri Tatbikatı — sentetik, yetkili, masa başı (tabletop) tatbikat motoru.
#
# Bu modül GERÇEK SALDIRI YAPMAZ, ağa çıkmaz, kimlik bilgisi/OTP/oturum çerezi
# toplamaz ve hiçbir şeyi EvidenceStore'a yazmaz. Kullanıcı saldırgan adımlarını
# seçerek senaryoyu yaşar; değerlendirme kullanıcının işaret ettiği savunma
# kontrollerine göre sentetik olarak yapılır. Amaç: mevcut kontrollerin hangi
# adımda saldırıyı engelleyeceğini/tespit edeceğini ve hangi tedbirlerin eksik
# olduğunu göstermek; gerçek bulgu üretmemek.
require 'securerandom'
require 'time'
require 'json'

module NetworkAnalyzer
  module AttackDrill
    DEFAULT_TARGET = '92.45.62.51'.freeze
    DEFAULT_SCENARIO = 'all'.freeze
    MAX_RUNS = 50
    TRUTHY = [true, 1, '1', 'true', 'yes', 'on', 'evet'].freeze
    PRIORITY_ORDER = { 'critical' => 0, 'high' => 1, 'medium' => 2, 'low' => 3 }.freeze
    SAFETY_NOTE = 'Bu modül sentetik bir masa başı tatbikatıdır; gerçek saldırı, ' \
                  'gerçek kimlik avı, OTP yakalama, oturum çerezi toplama veya ağ trafiği yoktur. ' \
                  'Sonuçlar kullanıcının işaretlediği savunma kontrollerine göre üretilen simülasyon ' \
                  'çıktısıdır; gerçek bulgu/kanıt değildir ve rapor kanıt havuzuna eklenmez.'.freeze

    # Savunma kontrolleri. `verification` gerçek doğrulamanın nasıl yapılacağını
    # (uygulama/IdP/operatör ayarı veya mevcut güvenli NetAnalyzer testi) anlatır.
    CONTROLS = {
      'fido2_passkeys' => {
        name: 'FIDO2 / Passkey (kimlik avına dirençli MFA)',
        priority: 'critical', category: 'Kimlik ve MFA',
        summary: 'Kritik hesaplarda parola + FIDO2/WebAuthn/passkey zorunlu kılınır; OTP ve push tek başına yeterli sayılmaz.',
        verification: 'Kimlik sağlayıcı (IdP) politika ekranından FIDO2/Passkey zorunluluğunu ve yedek anahtar envanterini doğrulayın. NetAnalyzer MFA sekmesi TOTP hijyenini denetler; FIDO2 kaydı uygulama tarafında doğrulanır.'
      },
      'number_matching' => {
        name: 'MFA number matching / ek bağlam',
        priority: 'high', category: 'Kimlik ve MFA',
        summary: 'Push onaylarında sayı eşleştirme veya cihaz/konum bağlamı gösterilir; kör onay ve yorgunluk saldırıları zorlaşır.',
        verification: 'IdP MFA ayarlarından number matching / ek bağlam özelliğinin tüm kullanıcılarda açık olduğunu doğrulayın.'
      },
      'helpdesk_identity_verification' => {
        name: 'Yardım masası kimlik doğrulama ve MFA sıfırlama prosedürü',
        priority: 'high', category: 'Süreç ve İnsan',
        summary: 'MFA cihaz sıfırlama/ekleme taleplerinde güçlü kimlik doğrulama, ikinci onay ve kayıt zorunludur.',
        verification: 'Yardım masası runbook’unu ve son MFA sıfırlama kayıtlarını inceleyin; test talebiyle prosedürün uygulandığını doğrulayın.'
      },
      'conditional_access' => {
        name: 'Risk tabanlı Conditional Access / cihaz uyumluluğu',
        priority: 'high', category: 'Erişim Kontrolü',
        summary: 'Yeni cihaz, olağan dışı konum veya riskli oturumlarda ek doğrulama/engelleme uygulanır.',
        verification: 'IdP erişim politikalarını inceleyin; yönetici hesabı dışında bir test hesabıyla yeni cihaz/konum senaryosunun politika günlüğüne düştüğünü doğrulayın.'
      },
      'session_binding' => {
        name: 'Oturum bağlama (token binding/DPoP) ve sıkı çerez politikası',
        priority: 'high', category: 'Oturum Güvenliği',
        summary: 'Oturum belirteçleri cihaza bağlanır, ömür kısadır, HttpOnly/Secure/SameSite ayarları uygulanır ve hassas işlemlerde yeniden doğrulama istenir.',
        verification: 'Uygulama oturum yapılandırmasını ve çerez bayraklarını inceleyin; NetAnalyzer HTTP/Web Posture sekmesindeki güvenlik başlıklarıyla birlikte değerlendirin.'
      },
      'session_revocation' => {
        name: 'Hızlı oturum ve token iptali',
        priority: 'high', category: 'Oturum Güvenliği',
        summary: 'Şüpheli oturumlarda tüm oturumlar/refresh token’lar tek tıkla iptal edilebilir ve olay müdahale akışına bağlanır.',
        verification: 'Test hesabıyla oturum iptal akışını çalıştırın; eski oturum/refresh token’ın artık kabul edilmediğini doğrulayın.'
      },
      'oauth_restriction' => {
        name: 'OAuth uygulama izinlerini kısıtlama ve yönetici onayı',
        priority: 'high', category: 'Erişim Kontrolü',
        summary: 'Kullanıcıların üçüncü taraf uygulamalara izin vermesi engellenir veya yönetici onayına tabidir; şüpheli izinler izlenir.',
        verification: 'IdP/Kurumsal uygulama izin politikasını ve son kullanıcı izin kayıtlarını inceleyin; bilinmeyen uygulama izni olmadığını doğrulayın.'
      },
      'email_gateway' => {
        name: 'E-posta güvenlik ağ geçidi ve bağlantı izolasyonu',
        priority: 'high', category: 'E-posta Güvenliği',
        summary: 'Gelen ekler/bağlantılar izole edilir, kimlik avı ve taklit alan adları filtrelenir; dış gönderen uyarıları gösterilir.',
        verification: 'E-posta ağ geçidi politikalarını ve son karantina/teslimat kayıtlarını kontrol edin; test e-postasıyla dış gönderen uyarısını doğrulayın.'
      },
      'dmarc' => {
        name: 'SPF, DKIM ve DMARC (enforce) + benzer alan adı izleme',
        priority: 'medium', category: 'E-posta Güvenliği',
        summary: 'Kurumsal alan adında sıkı SPF/DKIM/DMARC uygulanır; benzer alan adları izlenir ve marka koruması yapılır.',
        verification: 'NetAnalyzer OSINT/DNS hijyen sekmesiyle SPF/DKIM/DMARC kayıtlarını ve DMARC politikasını (p=reject) doğrulayın.'
      },
      'user_training' => {
        name: 'Kullanıcı farkındalığı ve tek tıkla bildirim',
        priority: 'medium', category: 'Süreç ve İnsan',
        summary: 'Çalışanlar kimlik avı/MFA yorgunluğunu tanır ve e-posta istemcisindeki bildirim düğmesiyle güvenliğe iletir.',
        verification: 'Farkındalık tatbikatı sonuçlarını ve bildirim düğmesi entegrasyonunu inceleyin; düzenli tatbikat takvimini doğrulayın.'
      },
      'edr_siem' => {
        name: 'EDR/SIEM korelasyonu, yeni cihaz ve olağan dışı oturum alarmı',
        priority: 'high', category: 'İzleme ve Tespit',
        summary: 'Yeni cihaz/konum, MFA bombardımanı, olağan dışı token kullanımı ve toplu dosya erişimi korelasyon kurallarıyla alarm üretir.',
        verification: 'NetAnalyzer Detection/SIEM ve Logs sekmelerindeki mevcut kuralları inceleyin; IdP/EDR denetim günlüklerinin merkezî toplandığını doğrulayın.'
      },
      'incident_playbook' => {
        name: 'Olay müdahale planı, iletişim ve tatbikat',
        priority: 'high', category: 'Süreç ve İnsan',
        summary: 'Hesap ele geçirme, oturum iptali, kanıt koruma, müşteri/ortak bildirimi ve kurtarma adımları yazılıdır; düzenli tatbikat yapılır.',
        verification: 'Olay müdahale runbook’unu ve son tatbikat raporunu inceleyin; kritik iletişim listelerinin güncel olduğunu doğrulayın.'
      },
      'repo_hardware_key' => {
        name: 'Kod deposu: donanım anahtarı, korumalı dal ve imzalı commit',
        priority: 'critical', category: 'Kod ve Veri',
        summary: 'Depo erişiminde FIDO2/donanım anahtarı zorunlu, ana dal korumalı, commit imzalama ve gözden geçirme kuralları etkin.',
        verification: 'Git sağlayıcısı ayarlarından dal koruma, zorunlu 2FA/FIDO2, imzalı commit ve erişim listesini doğrulayın.'
      },
      'least_privilege' => {
        name: 'En az yetki ve görev ayrılığı',
        priority: 'high', category: 'Erişim Kontrolü',
        summary: 'Demo/proje dosyalarına yalnızca ihtiyacı olanlar erişir; yayınlama ve kaynak kodu erişimi ayrıdır; eskimiş erişimler düzenli temizlenir.',
        verification: 'Depo/bulut erişim listelerini ve grup üyeliklerini inceleyin; ayrıcalıklı erişimlerin periyodik gözden geçirildiğini doğrulayın.'
      },
      'secret_scanning' => {
        name: 'Secret scanning ve otomatik anahtar rotasyonu',
        priority: 'high', category: 'Kod ve Veri',
        summary: 'Depo ve CI’da sır taraması aktiftir; sızan anahtarlar hızlıca döndürülür, eski anahtarlar iptal edilir.',
        verification: 'Depo secret scanning/CI kurallarını inceleyin; son tarama sonuçlarını ve anahtar rotasyon kayıtlarını doğrulayın.'
      },
      'dlp_egress' => {
        name: 'DLP / çıkış izleme ve demo filigranı',
        priority: 'medium', category: 'Kod ve Veri',
        summary: 'Hassas dosya aktarımı ve büyük çıkışlar izlenir; demo sürümleri kişiye özel filigran/işaretleme içerir.',
        verification: 'DLP/çıkış kurallarını ve demo dağıtım işaretleme sürecini inceleyin; test dosyasıyla alarm üretimini doğrulayın.'
      },
      'immutable_backup' => {
        name: 'Değiştirilemez yedekler ve kurtarma provası',
        priority: 'high', category: 'Kurtarma',
        summary: 'Kod, demo ve yapılandırma için değiştirilemez/çevrimdışı yedek alınır; düzenli kurtarma provası yapılır.',
        verification: 'Yedek politikalarını ve son kurtarma testi raporunu inceleyin; yedeklerin silme korumalı olduğunu doğrulayın.'
      },
      'sim_pin' => {
        name: 'Operatör SIM kilidi / port-out PIN',
        priority: 'high', category: 'Kimlik ve MFA',
        summary: 'Mobil hatlarda SIM değişimi/port-out için operatör PIN’i ve ek doğrulama açıktır; kritik hesaplar SMS 2FA’ya bağlı değildir.',
        verification: 'Operatör hesap ayarlarından port-out PIN ve SIM kilidini doğrulayın; kurumsal hesaplarda SMS 2FA kullanılmadığını kontrol edin.'
      }
    }.freeze

    # Senaryolar. Tüm adımlar sentetik ve masa başıdır; "choice" seçimi bir
    # saldırı talimatı değil, hangi savunma kontrolünün devrede olduğunu ölçen
    # senaryo dalıdır. `blocked_by` içindeki kontrollerden herhangi biri
    # işaretliyse adım engellenir; `detected_by` içindekiler tespit üretir.
    SCENARIOS = {
      'all' => {
        id: 'all', title: 'Çok Aşamalı Karma Senaryo',
        description: 'İlk temastan 2FA atlatma denemelerine (AiTM, push yorgunluğu, yardım masası, SIM swap) ve demo sürümünün çıkarılmasına uzanan sentetik zincir.',
        vectors: ['aitm_cookie', 'mfa_fatigue', 'sim_swap'],
        steps: [
          {
            id: 's1', title: 'Hedef keşfi ve ilk temas',
            attacker_context: 'Saldırgan, demo projeye erişimi olan çalışanı belirler ve ilk teması kurmayı dener.',
            defender_view: 'E-posta ağ geçidi, kullanıcı bildirimi ve dış gönderen uyarıları bu aşamada devreye girer.',
            mitre: ['T1589', 'T1566.002'],
            choices: [
              {
                id: 'email_lure', label: 'Güvenilir görünen acil giriş/teklif e-postası',
                detail: 'Sentetik senaryo: çalışana iş ortaklığı/ödeme konulu bir bağlantı gönderilir.',
                blocked_by: ['email_gateway'], detected_by: ['user_training'],
                controls: ['email_gateway', 'dmarc', 'user_training']
              },
              {
                id: 'social_contact', label: 'Anlık mesaj veya telefonla güvenilir kişi taklidi',
                detail: 'Sentetik senaryo: saldırgan kendini tanıdık bir iş ortağı olarak tanıtır.',
                blocked_by: [], detected_by: ['user_training', 'edr_siem'],
                controls: ['user_training', 'edr_siem']
              }
            ]
          },
          {
            id: 's2', title: 'Sahte giriş ve oturum ele geçirme (AiTM)',
            attacker_context: 'Saldırgan, gerçek giriş sayfasına benzeyen bir ara sayfa üzerinden kullanıcının oturumunu ele geçirmeyi dener.',
            defender_view: 'Kimlik avına dirençli MFA, oturum bağlama ve risk tabanlı erişim kontrolleri bu adımı hedefler.',
            mitre: ['T1566.002', 'T1539'],
            choices: [
              {
                id: 'aitm_session', label: 'Gerçek zamanlı vekil sayfa ile oturum ele geçirme',
                detail: 'Sentetik senaryo: kullanıcının giriş yaptığı oturum bilgisi saldırganın kontrolündeki ara sayfadan geçirilir.',
                blocked_by: ['fido2_passkeys', 'session_binding'],
                detected_by: ['conditional_access', 'edr_siem'],
                controls: ['fido2_passkeys', 'session_binding', 'conditional_access', 'edr_siem']
              }
            ]
          },
          {
            id: 's3', title: 'MFA/2FA bariyerini aşma denemesi',
            attacker_context: 'Saldırgan ikinci faktörü aşmak için farklı bir yol seçer: push yorgunluğu, yardım masası veya SIM swap.',
            defender_view: 'FIDO2/Passkey, number matching, yardım masası prosedürü ve operatör SIM kilidi bu yolları ayrı ayrı kapatır.',
            mitre: ['T1621', 'T1566', 'T1451'],
            choices: [
              {
                id: 'push_fatigue', label: 'MFA push yorgunluğu / tekrarlayan onay istekleri',
                detail: 'Sentetik senaryo: kullanıcıya art arda onay isteği gönderilir; yorgunlukla onaylaması hedeflenir.',
                blocked_by: ['fido2_passkeys', 'number_matching'],
                detected_by: ['edr_siem', 'user_training'],
                controls: ['fido2_passkeys', 'number_matching', 'conditional_access', 'edr_siem', 'user_training']
              },
              {
                id: 'helpdesk_reset', label: 'Yardım masasını arayarak MFA sıfırlama talebi',
                detail: 'Sentetik senaryo: saldırgan kendini çalışan gibi tanıtıp MFA cihazı ekletmeye çalışır.',
                blocked_by: ['helpdesk_identity_verification'],
                detected_by: ['helpdesk_identity_verification', 'edr_siem'],
                controls: ['helpdesk_identity_verification', 'fido2_passkeys', 'edr_siem']
              },
              {
                id: 'sim_swap', label: 'SIM swap / hat devralma',
                detail: 'Sentetik senaryo: saldırgan operatör hattını devralıp SMS tabanlı ikinci faktörü ele geçirmeye çalışır.',
                blocked_by: ['sim_pin', 'fido2_passkeys'],
                detected_by: ['edr_siem', 'conditional_access'],
                controls: ['sim_pin', 'fido2_passkeys', 'conditional_access', 'edr_siem']
              }
            ]
          },
          {
            id: 's4', title: 'Oturum/token tekrar kullanımı ve kalıcılık',
            attacker_context: 'Saldırgan ele geçirdiği oturumu başka bir cihazdan kullanmayı veya kalıcı OAuth izni bırakmayı dener.',
            defender_view: 'Oturum bağlama, hızlı iptal ve OAuth izin kısıtlaması bu aşamada belirleyicidir.',
            mitre: ['T1550.004', 'T1528'],
            choices: [
              {
                id: 'cookie_replay', label: 'Çalınan oturum bilgisini farklı cihazdan kullanma',
                detail: 'Sentetik senaryo: oturum bilgisi saldırganın cihazında tekrar kullanılır.',
                blocked_by: ['session_binding'],
                detected_by: ['conditional_access', 'edr_siem'],
                controls: ['session_binding', 'session_revocation', 'conditional_access', 'edr_siem']
              },
              {
                id: 'oauth_consent', label: 'Kalıcılık için üçüncü taraf OAuth izni oluşturma',
                detail: 'Sentetik senaryo: saldırgan ileride erişim için uygulama izni oluşturmayı dener.',
                blocked_by: ['oauth_restriction'], detected_by: ['edr_siem'],
                controls: ['oauth_restriction', 'edr_siem', 'session_revocation']
              }
            ]
          },
          {
            id: 's5', title: 'Kaynak kodu ve demo deposuna erişim',
            attacker_context: 'Saldırgan ele geçirdiği hesapla kod deposuna, bulut sürücüsüne veya demo derlemelerine erişmeyi dener.',
            defender_view: 'Donanım anahtarı, en az yetki, secret scanning ve EDR/SIEM korelasyonu bu aşamada devreye girer.',
            mitre: ['T1213', 'T1078', 'T1552.001'],
            choices: [
              {
                id: 'repo_access', label: 'Hesap üzerinden depo/bulut projesine erişim',
                detail: 'Sentetik senaryo: saldırgan ele geçirdiği oturumla proje dosyalarına göz atar.',
                blocked_by: ['repo_hardware_key', 'least_privilege'],
                detected_by: ['edr_siem', 'dlp_egress', 'secret_scanning'],
                controls: ['repo_hardware_key', 'least_privilege', 'edr_siem', 'secret_scanning']
              },
              {
                id: 'secret_reuse', label: 'Depoda bulunan yeniden kullanılan anahtarla yanal erişim',
                detail: 'Sentetik senaryo: depoda unutulmuş bir anahtarın başka erişimlerde kullanılması denenir.',
                blocked_by: ['secret_scanning', 'least_privilege'],
                detected_by: ['edr_siem'],
                controls: ['secret_scanning', 'least_privilege', 'edr_siem']
              }
            ]
          },
          {
            id: 's6', title: 'Demo sürümünü dışarı çıkarma / yayma',
            attacker_context: 'Saldırgan çalınan demo sürümünü dışarı kopyalamayı veya dağıtmayı dener.',
            defender_view: 'DLP/çıkış izleme, olay müdahale planı ve değiştirilemez yedekler son savunma hattıdır.',
            mitre: ['T1567', 'T1213'],
            choices: [
              {
                id: 'exfil_demo', label: 'Demo derlemesini dışarıya kopyalama/yükleme',
                detail: 'Sentetik senaryo: demo paketi harici bir depolama alanına aktarılır.',
                blocked_by: ['dlp_egress'], detected_by: ['edr_siem', 'incident_playbook'],
                controls: ['dlp_egress', 'edr_siem', 'incident_playbook', 'immutable_backup']
              },
              {
                id: 'public_leak', label: 'Demo sürümünü herkese açık kanaldan yayma',
                detail: 'Sentetik senaryo: demo sürümü kamuya açık bir kanalda paylaşılır.',
                blocked_by: ['dlp_egress'], detected_by: ['edr_siem', 'incident_playbook', 'immutable_backup'],
                controls: ['dlp_egress', 'edr_siem', 'incident_playbook', 'immutable_backup']
              }
            ]
          }
        ]
      },
      'aitm_cookie' => {
        id: 'aitm_cookie', title: 'AiTM Kimlik Avı + Oturum Çerezi',
        description: 'Gerçek zamanlı vekil sayfa, oturum çerezi/OAuth token ele geçirme ve depo erişimi odaklı sentetik zincir.',
        vectors: ['aitm_cookie'],
        steps: [
          {
            id: 's1', title: 'İlk temas / kimlik avı e-postası',
            attacker_context: 'Saldırgan hedefe güvenilir görünen bir bağlantı gönderir.',
            defender_view: 'E-posta güvenlik ağ geçidi ve kullanıcı farkındalığı.',
            mitre: ['T1566.002'],
            choices: [
              {
                id: 'email_link', label: 'Giriş/teklif bağlantısı içeren e-posta',
                detail: 'Sentetik senaryo: kullanıcı gelen bağlantıya tıklar.',
                blocked_by: ['email_gateway'], detected_by: ['user_training'],
                controls: ['email_gateway', 'dmarc', 'user_training']
              },
              {
                id: 'chat_msg', label: 'Anlık mesajla güvenilir kişi taklidi',
                detail: 'Sentetik senaryo: saldırgan mesajlaşma kanalından kendini tanıdık gösterir.',
                blocked_by: [], detected_by: ['user_training', 'edr_siem'],
                controls: ['user_training', 'edr_siem']
              }
            ]
          },
          {
            id: 's2', title: 'Sahte giriş / gerçek zamanlı oturum aktarımı',
            attacker_context: 'Saldırgan ara sayfa üzerinden oturum bilgisini ele geçirmeyi dener.',
            defender_view: 'FIDO2/Passkey ve oturum bağlama; tespit için Conditional Access/EDR.',
            mitre: ['T1566.002', 'T1539'],
            choices: [
              {
                id: 'aitm_relay', label: 'Vekil sayfa ile oturum çerezi/OAuth kodunu ele geçirme',
                detail: 'Sentetik senaryo: kullanıcının giriş akışı saldırganın ara sayfasından geçirilir.',
                blocked_by: ['fido2_passkeys', 'session_binding'],
                detected_by: ['conditional_access', 'edr_siem'],
                controls: ['fido2_passkeys', 'session_binding', 'conditional_access', 'edr_siem']
              }
            ]
          },
          {
            id: 's3', title: 'Ele geçirilen oturumu tekrar oynatma',
            attacker_context: 'Saldırgan çalınan oturum bilgisini kendi cihazında kullanmayı dener.',
            defender_view: 'Oturum bağlama, iptal ve OAuth izin kısıtlaması.',
            mitre: ['T1550.004', 'T1528'],
            choices: [
              {
                id: 'replay_cookie', label: 'Çalınan oturum çerezini farklı cihazdan kullanma',
                detail: 'Sentetik senaryo: oturum bilgisi farklı bir cihazda tekrar kullanılır.',
                blocked_by: ['session_binding'],
                detected_by: ['conditional_access', 'edr_siem'],
                controls: ['session_binding', 'session_revocation', 'conditional_access', 'edr_siem']
              },
              {
                id: 'oauth_app', label: 'Kalıcılık için OAuth uygulama izni oluşturma',
                detail: 'Sentetik senaryo: saldırgan üçüncü taraf uygulama izni oluşturmayı dener.',
                blocked_by: ['oauth_restriction'], detected_by: ['edr_siem'],
                controls: ['oauth_restriction', 'edr_siem', 'session_revocation']
              }
            ]
          },
          {
            id: 's4', title: 'Kaynak kodu / demo deposuna erişim',
            attacker_context: 'Saldırgan depo veya bulut sürücüsündeki demo sürümüne erişmeyi dener.',
            defender_view: 'Donanım anahtarı, en az yetki, secret scanning ve DLP.',
            mitre: ['T1213', 'T1078'],
            choices: [
              {
                id: 'repo_access', label: 'Ele geçirilen oturumla kod deposu/bulut sürücüsüne erişim',
                detail: 'Sentetik senaryo: saldırgan proje dosyalarını görüntülemeye çalışır.',
                blocked_by: ['repo_hardware_key', 'least_privilege'],
                detected_by: ['edr_siem', 'dlp_egress', 'secret_scanning'],
                controls: ['repo_hardware_key', 'least_privilege', 'edr_siem', 'secret_scanning']
              },
              {
                id: 'credential_reuse', label: 'Depoda bulunan yeniden kullanılan anahtarla yanal erişim',
                detail: 'Sentetik senaryo: eski bir anahtarın başka sistemlerde kullanılması denenir.',
                blocked_by: ['secret_scanning', 'least_privilege'],
                detected_by: ['edr_siem'],
                controls: ['secret_scanning', 'least_privilege', 'edr_siem']
              }
            ]
          },
          {
            id: 's5', title: 'Demo sürümünü dışarı çıkarma',
            attacker_context: 'Saldırgan demo derlemesini dışarı kopyalamayı dener.',
            defender_view: 'DLP/çıkış izleme, EDR/SIEM ve olay müdahale planı.',
            mitre: ['T1567', 'T1213'],
            choices: [
              {
                id: 'exfil_demo', label: 'Demo derlemesini dışarıya kopyalama/yükleme',
                detail: 'Sentetik senaryo: demo paketi harici depolamaya aktarılır.',
                blocked_by: ['dlp_egress'], detected_by: ['dlp_egress', 'edr_siem', 'incident_playbook'],
                controls: ['dlp_egress', 'edr_siem', 'incident_playbook', 'immutable_backup']
              },
              {
                id: 'leak_public', label: 'Demo sürümünü kamuya açık kanalda yayma',
                detail: 'Sentetik senaryo: demo sürümü herkese açık paylaşılır.',
                blocked_by: ['dlp_egress'], detected_by: ['edr_siem', 'incident_playbook', 'immutable_backup'],
                controls: ['dlp_egress', 'edr_siem', 'incident_playbook', 'immutable_backup']
              }
            ]
          }
        ]
      },
      'mfa_fatigue' => {
        id: 'mfa_fatigue', title: 'MFA Push Yorgunluğu / OTP Ele Geçirme',
        description: 'Tekrarlayan MFA istekleri, yardım masası sosyal mühendisliği ve OTP yakalama odaklı sentetik zincir.',
        vectors: ['mfa_fatigue'],
        steps: [
          {
            id: 's1', title: 'Parola / kimlik bilgisi ele geçirme denemesi',
            attacker_context: 'Saldırgan kullanıcının parolasını ele geçirmeyi dener.',
            defender_view: 'Kimlik avına dirençli MFA, e-posta güvenlik ağ geçidi ve kullanıcı farkındalığı.',
            mitre: ['T1566.002', 'T1078'],
            choices: [
              {
                id: 'password_phish', label: 'Sahte giriş sayfasıyla parola ele geçirme',
                detail: 'Sentetik senaryo: kullanıcı sahte sayfaya parolasını girer.',
                blocked_by: ['fido2_passkeys', 'email_gateway'],
                detected_by: ['user_training', 'edr_siem'],
                controls: ['fido2_passkeys', 'email_gateway', 'user_training', 'edr_siem']
              }
            ]
          },
          {
            id: 's2', title: 'MFA yorgunluğu / yardım masası denemesi',
            attacker_context: 'Saldırgan ikinci faktörü aşmak için push bombardımanı veya yardım masası yolunu seçer.',
            defender_view: 'Number matching, FIDO2 ve yardım masası kimlik doğrulama prosedürü.',
            mitre: ['T1621', 'T1566'],
            choices: [
              {
                id: 'push_bombing', label: 'Tekrarlayan MFA onay istekleri gönderme',
                detail: 'Sentetik senaryo: kullanıcıya çok sayıda onay isteği gönderilir.',
                blocked_by: ['fido2_passkeys', 'number_matching'],
                detected_by: ['edr_siem', 'user_training'],
                controls: ['fido2_passkeys', 'number_matching', 'conditional_access', 'edr_siem', 'user_training']
              },
              {
                id: 'helpdesk_social', label: 'Yardım masası üzerinden MFA sıfırlama/ekleme talebi',
                detail: 'Sentetik senaryo: saldırgan kendini çalışan gibi tanıtır.',
                blocked_by: ['helpdesk_identity_verification'],
                detected_by: ['helpdesk_identity_verification', 'edr_siem'],
                controls: ['helpdesk_identity_verification', 'fido2_passkeys', 'edr_siem']
              }
            ]
          },
          {
            id: 's3', title: 'OTP yakalama / gerçek zamanlı aktarım',
            attacker_context: 'Saldırgan kullanıcının tek kullanımlık kodunu sahte sayfada girmesini hedefler.',
            defender_view: 'FIDO2/Passkey bu yolu doğrudan kapatır; oturum bağlama ve Conditional Access tespit sağlar.',
            mitre: ['T1566.002', 'T1539'],
            choices: [
              {
                id: 'otp_phish', label: 'OTP’nin sahte sayfaya girilmesini sağlama',
                detail: 'Sentetik senaryo: kullanıcı sahte sayfaya tek kullanımlık kodunu girer.',
                blocked_by: ['fido2_passkeys'], detected_by: ['edr_siem', 'conditional_access'],
                controls: ['fido2_passkeys', 'session_binding', 'conditional_access', 'edr_siem']
              }
            ]
          },
          {
            id: 's4', title: 'Hesap ve proje erişimi',
            attacker_context: 'Saldırgan ele geçirdiği hesapla proje/demo dosyalarına erişmeyi dener.',
            defender_view: 'En az yetki, depo koruması, DLP ve EDR/SIEM.',
            mitre: ['T1213', 'T1567'],
            choices: [
              {
                id: 'account_access', label: 'Hesaptaki proje/demo dosyalarına erişim',
                detail: 'Sentetik senaryo: saldırgan demo dosyalarını açmaya çalışır.',
                blocked_by: ['least_privilege', 'repo_hardware_key'],
                detected_by: ['edr_siem', 'dlp_egress'],
                controls: ['least_privilege', 'repo_hardware_key', 'dlp_egress', 'edr_siem', 'immutable_backup']
              }
            ]
          }
        ]
      },
      'sim_swap' => {
        id: 'sim_swap', title: 'SIM Swap / Operatör Ele Geçirme',
        description: 'Mobil hat devralma, SMS tabanlı 2FA’yı aşma ve yeni cihazdan hesap ele geçirme odaklı sentetik zincir.',
        vectors: ['sim_swap'],
        steps: [
          {
            id: 's1', title: 'Operatör hattını devralma denemesi',
            attacker_context: 'Saldırgan operatörü arayarak hattın devralınmasını dener.',
            defender_view: 'Operatör port-out PIN/SIM kilidi ve EDR/SIEM uyarıları.',
            mitre: ['T1451', 'T1566'],
            choices: [
              {
                id: 'port_out', label: 'Sosyal mühendislikle port-out / SIM değişimi talebi',
                detail: 'Sentetik senaryo: saldırgan kendini hat sahibi gibi tanıtır.',
                blocked_by: ['sim_pin'], detected_by: ['edr_siem', 'user_training'],
                controls: ['sim_pin', 'edr_siem', 'user_training']
              },
              {
                id: 'insider', label: 'Bayi/operatör içi yönlendirme',
                detail: 'Sentetik senaryo: yetkisiz bir iç temasla hat değişimi denenir.',
                blocked_by: ['sim_pin'], detected_by: ['edr_siem'],
                controls: ['sim_pin', 'edr_siem', 'incident_playbook']
              }
            ]
          },
          {
            id: 's2', title: 'SMS 2FA’yı kullanma denemesi',
            attacker_context: 'Saldırgan devralınan hattan gelen SMS kodunu kullanmayı dener.',
            defender_view: 'FIDO2/Passkey ve SMS 2FA’nın kapatılması.',
            mitre: ['T1111'],
            choices: [
              {
                id: 'sms_intercept', label: 'SIM üzerinden gelen SMS OTP’yi kullanma',
                detail: 'Sentetik senaryo: saldırgan SMS ile gelen kodu girmeyi dener.',
                blocked_by: ['fido2_passkeys', 'sim_pin'],
                detected_by: ['edr_siem', 'conditional_access'],
                controls: ['fido2_passkeys', 'sim_pin', 'conditional_access', 'edr_siem']
              }
            ]
          },
          {
            id: 's3', title: 'Yeni cihazdan oturum açma',
            attacker_context: 'Saldırgan yeni cihaz/konumdan hesaba girmeyi dener.',
            defender_view: 'Conditional Access, oturum bağlama ve EDR/SIEM.',
            mitre: ['T1078', 'T1550.004'],
            choices: [
              {
                id: 'new_device', label: 'Yeni cihaz/konumdan hesap erişimi',
                detail: 'Sentetik senaryo: saldırgan kendi cihazından oturum açar.',
                blocked_by: ['conditional_access', 'session_binding'],
                detected_by: ['conditional_access', 'edr_siem'],
                controls: ['conditional_access', 'session_binding', 'edr_siem', 'incident_playbook']
              }
            ]
          },
          {
            id: 's4', title: 'Proje/demo erişimi ve sızıntı',
            attacker_context: 'Saldırgan hesaba bağlı depo/bulut projelerindeki demo sürümünü çıkarmayı dener.',
            defender_view: 'Depo koruması, en az yetki, secret scanning, DLP ve yedekler.',
            mitre: ['T1213', 'T1567'],
            choices: [
              {
                id: 'repo_cloud', label: 'Depo/bulut projelerine erişim ve demo sızıntısı',
                detail: 'Sentetik senaryo: saldırgan proje dosyalarını dışarıya kopyalamayı dener.',
                blocked_by: ['repo_hardware_key', 'least_privilege'],
                detected_by: ['edr_siem', 'dlp_egress', 'secret_scanning'],
                controls: ['repo_hardware_key', 'least_privilege', 'dlp_egress', 'edr_siem', 'secret_scanning', 'immutable_backup']
              }
            ]
          }
        ]
      }
    }.freeze

    @mutex = Mutex.new
    @runs = {}

    class << self
      def truthy?(value)
        v = value.is_a?(String) ? value.strip.downcase : value
        TRUTHY.include?(v)
      end

      def status(default_target: DEFAULT_TARGET, authorized_targets: [])
        sanitize(
          status: 'ok',
          simulated: true,
          synthetic: true,
          defensive_only: true,
          no_real_attack: true,
          not_evidence: true,
          consent_required: true,
          default_target: safe_text(default_target, 253),
          authorized_targets: Array(authorized_targets).map { |t| safe_text(t, 253) }.reject(&:empty?),
          scenario_count: SCENARIOS.length,
          control_count: CONTROLS.length,
          scenarios: catalog_scenarios,
          controls: catalog_controls,
          safety_note: SAFETY_NOTE
        )
      end

      def catalog_scenarios
        SCENARIOS.map do |id, s|
          {
            id: id, title: s[:title], description: s[:description],
            vectors: s[:vectors], steps_total: s[:steps].length
          }
        end
      end

      def catalog_controls
        CONTROLS.map do |id, c|
          {
            id: id, name: c[:name], priority: c[:priority], category: c[:category],
            summary: c[:summary], verification: c[:verification]
          }
        end
      end

      def start(scenario: DEFAULT_SCENARIO, target: nil, consent: nil, authorized: nil,
                controls: {}, scope_check: nil, audit: nil)
        return denied unless truthy?(consent) && truthy?(authorized)

        sid = scenario.to_s.strip.downcase
        sid = DEFAULT_SCENARIO if sid.empty?
        scen = SCENARIOS[sid]
        unless scen
          return error('invalid_scenario', detail: "Geçerli senaryolar: #{SCENARIOS.keys.join(', ')}",
                       scenario: sid)
        end

        t = target.to_s.strip
        t = DEFAULT_TARGET if t.empty?
        unless valid_target?(t)
          return error('invalid_target', detail: 'Hedef IP veya hostname biçiminde olmalıdır')
        end

        allowed = begin
          checker = scope_check || lambda do |h|
            if defined?(NetworkAnalyzer::AuthzScope)
              res = NetworkAnalyzer::AuthzScope.authorized?(h, 'scan')
              res.is_a?(Array) ? res[0] : res
            else
              false
            end
          end
          r = checker.call(t)
          r.is_a?(Array) ? !!r[0] : !!r
        rescue StandardError
          false
        end
        unless allowed
          return { status: 'denied', ok: false, reason: 'target_out_of_scope', target: t,
                   detail: 'Hedef AuthzScope yetki kapsamında değil; tatbikat başlatılmadı',
                   simulated: true, synthetic: true, not_evidence: true }
        end

        ctrl = sanitize_controls(controls)
        now = Time.now.utc.iso8601
        run = {
          id: "dr_#{SecureRandom.hex(5)}",
          scenario: sid,
          scenario_title: scen[:title],
          scenario_description: scen[:description],
          target: t,
          status: 'in_progress',
          simulated: true, synthetic: true, defensive_only: true,
          no_real_attack: true, not_evidence: true,
          consent_recorded: true, authorized_recorded: true,
          scope_authorized: true,
          controls: ctrl,
          started_at: now, completed_at: nil,
          step_index: 0, steps_total: scen[:steps].length,
          current_step_id: scen[:steps][0][:id],
          results: [],
          chain_outcome: nil, stopped_at: nil,
          risk_score: nil, risk_level: nil, risk_grade: nil,
          detected_any: false, blocked_any: false,
          blocking_controls: [], detecting_controls: [],
          missing_controls: [], present_controls: [],
          action_plan: [],
          next_step: nil,
          safety_note: SAFETY_NOTE
        }
        finalize_run(run, scen)

        @mutex.synchronize do
          @runs[run[:id]] = run
          if @runs.length > MAX_RUNS
            @runs.keys.first(@runs.length - MAX_RUNS).each { |old| @runs.delete(old) }
          end
        end

        notify_audit(audit, action: 'attack_drill_started', target: t,
                     result: { run_id: run[:id], scenario: sid, controls_present: ctrl.select { |_, v| v }.keys.length,
                               synthetic: true, no_real_attack: true })
        deep_dup(run)
      rescue StandardError => e
        error('drill_error', detail: safe_text(e.message, 200))
      end

      def answer(run_id:, step_id: nil, choice: nil, consent: nil, authorized: nil, audit: nil)
        return denied unless truthy?(consent) && truthy?(authorized)

        rid = run_id.to_s.strip
        return error('run_id_required') if rid.empty?

        @mutex.synchronize do
          run = @runs[rid]
          return error('run_not_found', id: rid) unless run
          return error('run_completed', id: rid) unless run[:status] == 'in_progress'

          scen = SCENARIOS[run[:scenario]]
          idx = run[:step_index].to_i
          step = scen[:steps][idx]
          return error('invalid_step', id: rid) unless step

          wanted_step = step_id.to_s.strip
          if !wanted_step.empty? && wanted_step != step[:id]
            return error('step_mismatch', expected: step[:id], given: wanted_step)
          end

          cid = choice.to_s.strip
          return error('choice_required', step_id: step[:id]) if cid.empty?

          ch = step[:choices].find { |c| c[:id] == cid }
          return error('invalid_choice', step_id: step[:id], choice: cid) unless ch

          result = evaluate_step(step, ch, run[:controls])
          run[:results] << result

          if result[:blocked]
            run[:status] = 'completed'
            run[:chain_outcome] = 'blocked'
            run[:stopped_at] = step[:id]
            run[:completed_at] = Time.now.utc.iso8601
          elsif idx + 1 >= scen[:steps].length
            run[:status] = 'completed'
            detected = run[:results].any? { |r| r[:detected] }
            run[:chain_outcome] = detected ? 'detected_not_blocked' : 'succeeded_undetected'
            run[:completed_at] = Time.now.utc.iso8601
          else
            run[:step_index] = idx + 1
            run[:current_step_id] = scen[:steps][idx + 1][:id]
          end

          finalize_run(run, scen)
          notify_audit(audit, action: 'attack_drill_step', target: run[:target],
                       result: { run_id: rid, step_id: step[:id], choice: cid,
                                 outcome: result[:outcome], chain_outcome: run[:chain_outcome],
                                 synthetic: true, no_real_attack: true })
          deep_dup(run)
        end
      rescue StandardError => e
        error('drill_error', detail: safe_text(e.message, 200))
      end

      def get_run(run_id)
        rid = run_id.to_s.strip
        run = @mutex.synchronize { @runs[rid] && deep_dup(@runs[rid]) }
        return error('run_not_found', id: rid) unless run
        run
      end

      def list_runs
        runs = @mutex.synchronize do
          @runs.values.sort_by { |r| r[:started_at].to_s }.reverse.map do |r|
            {
              id: r[:id], scenario: r[:scenario], scenario_title: r[:scenario_title],
              target: r[:target], status: r[:status], chain_outcome: r[:chain_outcome],
              risk_score: r[:risk_score], risk_level: r[:risk_level],
              answered: r[:results].length, steps_total: r[:steps_total],
              started_at: r[:started_at], completed_at: r[:completed_at],
              simulated: true, synthetic: true, not_evidence: true
            }
          end
        end
        {
          status: 'completed', total: runs.length, runs: runs,
          simulated: true, synthetic: true, not_evidence: true, note: SAFETY_NOTE
        }
      end

      def report(run_id, format: 'json')
        fmt = format.to_s.strip.downcase
        fmt = 'json' if fmt.empty?
        return error('invalid_format', detail: 'Desteklenen formatlar: json, html') unless %w[json html].include?(fmt)

        run = get_run(run_id)
        return run if run[:status] == 'error'

        if fmt == 'html'
          {
            status: 'completed', format: 'html', run_id: run[:id],
            filename: "tatbikat-#{run[:id]}.html",
            html: report_html(run), simulated: true, synthetic: true, not_evidence: true
          }
        else
          {
            status: 'completed', format: 'json', run: run,
            simulated: true, synthetic: true, not_evidence: true, safety_note: SAFETY_NOTE
          }
        end
      end

      def report_html(run)
        h = ->(v) { html_escape(v) }
        outcome_text = {
          'blocked' => 'Zincir engellendi',
          'detected_not_blocked' => 'Tespit edildi ancak engellenmedi',
          'succeeded_undetected' => 'Tespit edilmeden tamamlandı'
        }[run[:chain_outcome].to_s] || 'Devam ediyor'
        rows = run[:results].map do |r|
          {
            'Adım' => "#{r[:step_id]} — #{r[:title]}",
            'Seçilen yol' => r[:choice_label],
            'MITRE' => Array(r[:mitre]).join(', '),
            'Sonuç' => { 'blocked' => 'ENGELENDİ', 'detected' => 'TESPİT EDİLDİ', 'succeeded' => 'GEÇTİ' }[r[:outcome].to_s] || r[:outcome].to_s,
            'Engelleyen kontrol' => Array(r[:blocked_by_controls]).map { |id| control_name(id) }.join(', '),
            'Tespit eden kontrol' => Array(r[:detected_by_controls]).map { |id| control_name(id) }.join(', '),
            'Eksik kontroller' => Array(r[:missing_controls]).map { |id| control_name(id) }.join(', ')
          }
        end
        plan_rows = Array(run[:action_plan]).map do |a|
          {
            'Öncelik' => priority_label(a[:priority]),
            'Kontrol' => a[:name],
            'Kategori' => a[:category],
            'Neden' => a[:summary],
            'Nasıl doğrulanır' => a[:verification]
          }
        end
        present_rows = Array(run[:present_controls]).map do |id|
          c = CONTROLS[id] || {}
          "<li><b>#{h.call(control_name(id))}</b> — #{h.call(c[:summary])}</li>"
        end
        blocking_rows = Array(run[:blocking_controls]).map { |id| "<li>#{h.call(control_name(id))}</li>" }

        html = +"<!DOCTYPE html><html lang=\"tr\"><head><meta charset=\"utf-8\">"
        html << "<title>Sentetik Tatbikat Raporu #{h.call(run[:id])}</title>"
        html << "<style>body{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:24px;color:#1b2430;line-height:1.5}" \
                "h1,h2,h3{color:#0b3d5c}table{border-collapse:collapse;width:100%;margin:10px 0 18px}" \
                "th,td{border:1px solid #b9c7d4;padding:6px 8px;text-align:left;vertical-align:top;font-size:13px}" \
                "th{background:#eaf2f8}.warn{background:#fff3cd;border:1px solid #e0a800;padding:10px 12px;border-radius:6px}" \
                ".meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:8px;margin:12px 0}" \
                ".meta div{background:#f5f8fa;padding:8px;border-radius:6px}.muted{color:#52616b;font-size:12px}" \
                "code{background:#eef3f7;padding:1px 4px;border-radius:3px}</style></head><body>"
        html << "<h1>Sentetik Saldırı Zinciri Tatbikat Raporu</h1>"
        html << "<div class=\"warn\"><b>Uyarı:</b> Bu rapor kontrollü bir masa başı tatbikatıdır. Gerçek saldırı, " \
                "gerçek log veya gerçek bulgu değildir; EvidenceStore/rapor kanıt havuzuna eklenmez. " \
                "Kontroller kullanıcı tarafından öz-değerlendirme olarak işaretlenmiştir. Sonuçlar " \
                "üretilmiş simülasyon çıktısıdır; gerçek doğrulama için ilgili güvenli testleri ayrıca çalıştırın.</div>"
        html << "<div class=\"meta\">"
        html << "<div><b>Run ID:</b> #{h.call(run[:id])}</div>"
        html << "<div><b>Senaryo:</b> #{h.call(run[:scenario_title])}</div>"
        html << "<div><b>Hedef:</b> #{h.call(run[:target])}</div>"
        html << "<div><b>Durum:</b> #{h.call(run[:status])}</div>"
        html << "<div><b>Zincir sonucu:</b> #{h.call(outcome_text)}</div>"
        html << "<div><b>Risk puanı:</b> #{h.call(run[:risk_score].nil? ? '—' : "#{run[:risk_score]} / 100 (#{run[:risk_level]})")}</div>"
        html << "<div><b>Başlangıç:</b> #{h.call(run[:started_at])}</div>"
        html << "<div><b>Bitiş:</b> #{h.call(run[:completed_at] || '—')}</div>"
        html << "</div>"
        html << "<p class=\"muted\">#{h.call(SAFETY_NOTE)}</p>"
        html << "<h2>1. Saldırı Zinciri Adımları (Sentetik)</h2>"
        html << html_table(rows, 'Henüz adım yok.')
        html << "<h2>2. Öncelikli Aksiyon Planı</h2>"
        html << (plan_rows.empty? ? '<p>Seçilen yoldaki tüm önerilen kontroller mevcut olarak işaretli.</p>' : html_table(plan_rows))
        html << "<h2>3. Mevcut / İşleyen Kontroller</h2>"
        html << (present_rows.empty? ? '<p>Mevcut olarak işaretlenen önerilen kontrol yok.</p>' : "<ul>#{present_rows.join}</ul>")
        unless blocking_rows.empty?
          html << "<h3>Zinciri Durduran Kontroller</h3><ul>#{blocking_rows.join}</ul>"
        end
        html << "<h2>4. Gerçek Doğrulama Notu</h2>"
        html << "<p>Bu rapor kontrol durumunu beyanınıza göre simüle eder. Aşağıdaki güvenli doğrulamaları " \
                "yetkili hedeflerinizde ayrıca çalıştırın: NetAnalyzer <b>2FA/MFA</b> sekmesi (kendi TOTP hijyeniniz), " \
                "<b>OSINT/DNS hijyen</b> (SPF/DKIM/DMARC), <b>HTTP/Web Posture</b> (çerez/başlık ayarları), " \
                "<b>Detection/SIEM</b> (alarm kuralları), <b>Yetki/Kimlik</b> (AuthzScope ve audit kaydı). " \
                "Üçüncü kişilere ait hesaplar veya izinsiz sistemler üzerinde test yapmayın.</p>"
        html << "<p class=\"muted\">Generated by NetAnalyzer AttackDrill — synthetic tabletop, not evidence.</p>"
        html << "</body></html>"
        html
      end

      def reset!
        @mutex.synchronize { @runs.clear }
        { status: 'ok', cleared: true }
      end

      private

      def denied
        { status: 'denied', ok: false, reason: 'consent_required', error: 'consent_required',
          detail: 'consent=true ve authorized=true zorunludur', simulated: true, synthetic: true,
          not_evidence: true }
      end

      def error(reason, detail: nil, **extra)
        out = { status: 'error', ok: false, reason: reason.to_s,
                simulated: true, synthetic: true, not_evidence: true }
        out[:detail] = safe_text(detail, 300) if detail
        extra.each { |k, v| out[k] = v.is_a?(String) ? safe_text(v, 300) : v }
        out
      end

      def valid_target?(target)
        t = target.to_s.strip
        return false if t.empty? || t.length > 253
        return false if t.match?(/[\s\x00-\x1f\x7f]/)
        t.match?(/\A[A-Za-z0-9][A-Za-z0-9.\-:\[\]\/_%]*\z/)
      end

      def sanitize_controls(input)
        data = input.is_a?(Hash) ? input : {}
        CONTROLS.keys.each_with_object({}) do |id, out|
          raw = if data.key?(id) then data[id]
                elsif data.key?(id.to_sym) then data[id.to_sym]
                else false
                end
          out[id] = truthy?(raw) ? true : false
        end
      end

      def public_step(step)
        {
          id: step[:id], title: step[:title],
          attacker_context: step[:attacker_context],
          defender_view: step[:defender_view],
          mitre: step[:mitre],
          choices: step[:choices].map do |c|
            { id: c[:id], label: c[:label], detail: c[:detail] }
          end
        }
      end

      def evaluate_step(step, choice, controls)
        blocking = Array(choice[:blocked_by]).select { |id| truthy?(controls[id]) }
        detecting = Array(choice[:detected_by]).select { |id| truthy?(controls[id]) }
        blocked = !blocking.empty?
        detected = blocking.empty? && !detecting.empty?
        outcome = if blocked then 'blocked'
                  elsif detected then 'detected'
                  else 'succeeded'
                  end
        recommended = Array(choice[:controls]).map(&:to_s).uniq
        present = recommended.select { |id| truthy?(controls[id]) }
        missing = recommended - present
        observation = if blocked
                        "Sentetik gözlem: seçilen yol mevcut kontrol tarafından engellendi (#{blocking.map { |id| control_name(id) }.join(', ')}). Zincir bu adımda durduruldu."
                      elsif detected
                        "Sentetik gözlem: engelleyen kontrol yok; etkinlik tespit edildi (#{detecting.map { |id| control_name(id) }.join(', ')}). Saldırgan zincire devam edebilir; müdahale hızı kritik."
                      else
                        'Sentetik gözlem: ilgili kontrol tanımlı değil; saldırgan bu adımı tespit edilmeden geçti.'
                      end
        {
          step_id: step[:id], title: step[:title], choice: choice[:id],
          choice_label: choice[:label], detail: choice[:detail],
          mitre: step[:mitre], outcome: outcome,
          blocked: blocked, detected: detected,
          blocked_by_controls: blocking,
          detected_by_controls: detecting,
          present_controls: present,
          missing_controls: missing,
          recommended_controls: recommended,
          synthetic_observation: observation,
          synthetic: true, not_evidence: true,
          answered_at: Time.now.utc.iso8601
        }
      end

      def finalize_run(run, scen)
        results = run[:results]
        run[:detected_any] = results.any? { |r| r[:detected] }
        run[:blocked_any] = results.any? { |r| r[:blocked] }
        run[:blocking_controls] = results.flat_map { |r| r[:blocked_by_controls] }.uniq
        run[:detecting_controls] = results.flat_map { |r| r[:detected_by_controls] }.uniq
        recommended = results.flat_map { |r| r[:recommended_controls] }.uniq
        present = recommended.select { |id| truthy?(run[:controls][id]) }
        missing = recommended - present
        run[:present_controls] = present
        run[:missing_controls] = missing
        run[:action_plan] = missing
                             .sort_by { |id| [PRIORITY_ORDER[(CONTROLS[id] || {})[:priority]].to_i, control_name(id)] }
                             .map do |id|
          c = CONTROLS[id] || {}
          {
            control_id: id, name: c[:name] || id, priority: c[:priority] || 'medium',
            category: c[:category] || 'Genel', summary: c[:summary], verification: c[:verification],
            status: 'missing'
          }
        end

        if results.empty?
          run[:risk_score] = nil
          run[:risk_level] = nil
          run[:risk_grade] = nil
        else
          weights = { 'succeeded' => 2.0, 'detected' => 1.0, 'blocked' => 0.0 }
          raw = results.sum { |r| weights[r[:outcome].to_s] || 0.0 }
          max = 2.0 * [scen[:steps].length, 1].max
          score = ((raw / max) * 100).round
          run[:risk_score] = score
          run[:risk_level] = if score >= 80 then 'critical'
                            elsif score >= 60 then 'high'
                            elsif score >= 35 then 'medium'
                            elsif score >= 15 then 'low'
                            else 'minimal'
                            end
          run[:risk_grade] = if score >= 80 then 'F'
                            elsif score >= 60 then 'D'
                            elsif score >= 35 then 'C'
                            elsif score >= 15 then 'B'
                            else 'A'
                            end
        end

        if run[:status] == 'in_progress'
          idx = run[:step_index].to_i
          step = scen[:steps][idx]
          run[:current_step_id] = step ? step[:id] : nil
          run[:next_step] = step ? public_step(step) : nil
        else
          run[:current_step_id] = nil
          run[:next_step] = nil
        end
      end

      def control_name(id)
        c = CONTROLS[id.to_s]
        c ? c[:name] : id.to_s
      end

      def priority_label(p)
        { 'critical' => 'Kritik', 'high' => 'Yüksek', 'medium' => 'Orta', 'low' => 'Düşük' }[p.to_s] || p.to_s
      end

      def notify_audit(audit, payload)
        return unless audit.respond_to?(:call)
        audit.call(payload)
      rescue StandardError
        nil
      end

      def deep_dup(obj)
        case obj
        when Hash then obj.each_with_object({}) { |(k, v), out| out[k] = deep_dup(v) }
        when Array then obj.map { |v| deep_dup(v) }
        else obj
        end
      end

      def sanitize(obj)
        deep_dup(obj)
      end

      def safe_text(value, max = 300)
        value.to_s.encode('UTF-8', invalid: :replace, undef: :replace, replace: '?')
             .gsub(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/, '')[0, max].to_s
      rescue StandardError
        value.to_s.b[0, max].to_s
      end

      def html_escape(value)
        value.to_s.encode('UTF-8', invalid: :replace, undef: :replace, replace: '?')
             .gsub('&', '&amp;').gsub('<', '&lt;').gsub('>', '&gt;')
             .gsub('"', '&quot;').gsub("'", '&#39;')
      rescue StandardError
        value.to_s.b.gsub('&', '&amp;').gsub('<', '&lt;')
      end

      def html_table(rows, empty = 'Kayıt yok.')
        return "<p>#{html_escape(empty)}</p>" if rows.empty?
        headers = rows.first.keys
        out = +'<table><thead><tr>'
        headers.each { |k| out << "<th>#{html_escape(k)}</th>" }
        out << '</tr></thead><tbody>'
        rows.each do |r|
          out << '<tr>'
          headers.each do |k|
            val = r[k]
            out << "<td>#{val.to_s.empty? ? '—' : html_escape(val)}</td>"
          end
          out << '</tr>'
        end
        out << '</tbody></table>'
        out
      end
    end
  end
end
