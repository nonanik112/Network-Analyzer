# Saldırı Zinciri Tatbikatı (`attack_drill.rb`)

NetAnalyzer PRO içindeki **sentetik, masa başı (tabletop) saldırı zinciri tatbikatı** modülüdür.
Amaç, mevcut savunma kontrollerinizin bir saldırı zincirinin hangi adımını engelleyeceğini veya tespit
edeceğini güvenli biçimde yaşamak ve eksik tedbirler için öncelikli aksiyon planı üretmektir.

## Güvenlik sınırları

- **Gerçek saldırı yoktur.** Modül ağa çıkmaz, paket göndermez, kimlik avı sayfası barındırmaz.
- **Kimlik bilgisi/OTP/oturum çerezi toplanmaz veya saklanmaz.** Secret alanı dahi yoktur.
- **Gerçek bulgu/kanıt değildir.** Tüm yanıtlar `simulated: true`, `synthetic: true`, `defensive_only: true`,
  `no_real_attack: true`, `not_evidence: true` etiketlidir.
- **EvidenceStore ve 53 bölümlük gerçek rapora yazılmaz.** Tatbikat kayıtları yalnızca süreç belleğinde
  (en fazla 50 çalışma) tutulur; ayrı JSON/HTML tatbikat raporu üretilir. Gerçek rapor bölüm sayısı 53 kalır.
- **Onay ve kapsam kapısı:** Her başlatma/adım/raporlama öncesi `consent=true` ve `authorized=true` zorunludur;
  hedef `AuthzScope` üzerinden `scan` eylemi için yetkili olmalıdır. Kapsam dışı hedefler fail-closed reddedilir
  (`target_out_of_scope`), onaysız istekler `consent_required` döner ve hiçbir çalışma kaydı oluşturmaz.
  Varsayılan yetkili hedef `config/authorized_scope.json` içindeki `92.45.62.51` adresidir.
- **Audit:** Başlatma ve her adım cevabı `log/authorized_actions.jsonl` dosyasına sentetik bayraklarla yazılır.
- **Değerlendirme öz-beyana dayalıdır.** Kullanıcı hangi savunma kontrollerinin mevcut olduğunu işaretler;
  sistem bu beyana göre saldırı adımını simüle eder. Gerçek doğrulama için önerilen güvenli testler ayrıca çalıştırılmalıdır.

## Senaryolar (vektörler)

| Senaryo ID | Başlık | Kapsanan vektörler |
|---|---|---|
| `all` | Çok Aşamalı Karma Senaryo | İlk temas → AiTM/oturum çerezi → MFA push yorgunluğu / yardım masası / SIM swap → oturum tekrarı & OAuth → depo erişimi → demo sızıntısı |
| `aitm_cookie` | AiTM Kimlik Avı + Oturum Çerezi | Kimlik avı bağlantısı → gerçek zamanlı vekil sayfa → çerez/OAuth tekrarı → kaynak kodu erişimi → sızıntı |
| `mfa_fatigue` | MFA Push Yorgunluğu / OTP Ele Geçirme | Parola avı → push bombardımanı veya yardım masası → OTP yakalama/aktarım → hesap/depo erişimi |
| `sim_swap` | SIM Swap / Operatör Ele Geçirme | Port-out/SIM değişimi → SMS 2FA kullanımı → yeni cihaz oturumu → depo/bulut sızıntısı |
| `helpdesk_takeover` | Yardım Masası Üzerinden Hesap Devralma | Çalışan bilgisi toplama → yardım masası araması/sahte bilet → MFA sıfırlama ve yeni cihaz kaydı → yeni oturum/OAuth kalıcılığı → depo/sızıntı |
| `oauth_persistence` | OAuth İzin Kötüye Kullanımı ve Kalıcı Erişim | Uygulama izin ekranı onayı → uygulama belirteciyle posta/dosya erişimi → refresh token/ek uygulama kimlik bilgisi → veri toplama ve sızıntı |

### Savunma kontrolleri

20 kontrol tanımlıdır (`attack_drill.rb` → `CONTROLS`): FIDO2/passkey, number matching, yardım masası kimlik
doğrulama, Conditional Access, oturum bağlama (token binding/DPoP), hızlı oturum iptali, OAuth izin kısıtlaması,
e-posta güvenlik ağ geçidi, SPF/DKIM/DMARC, kullanıcı farkındalığı, EDR/SIEM korelasyonu, olay müdahale planı,
kod deposu donanım anahtarı/dal koruması, en az yetki, secret scanning, DLP/çıkış izleme, değiştirilemez yedekler,
operatör SIM kilidi/port-out PIN, token koruması/sürekli erişim değerlendirmesi (CAE) ve OAuth uygulama
envanteri/periyodik izin gözden geçirmesi.

### MITRE ATT&CK eşlemesi ve tespit önceliği

Her senaryo adımı kullandığı teknikleri (`mitre`) taşır. `MITRE_TECHNIQUES` katalogu her teknik için ad, taktik,
önem, açıklama, tespit ipucu, ilişkili Sigma kuralı (ör. `identity_mfa_fatigue.yml`,
`identity_aitm_session_replay.yml`, `identity_helpdesk_mfa_reset.yml`, `identity_oauth_consent_grant.yml`,
`win_explicit_credential_logon.yml`) ve önerilen kontrolleri içerir. `GET /api/drill/status` yanıtı
`mitre_technique_count`, `mitre_techniques` ve senaryo bazlı `mitre`/`mitre_details` alanlarını döner.

Çalışma yanıtları ve `GET /api/drill/run/:id` şu sentetik alanları içerir:

- `mitre_mapping`: senaryodaki her teknik için `coverage_status` (`uncovered`, `detected_not_blocked`,
  `blocked`, `not_exercised`), `step_ids`, `sigma_rules` ve `detection_hint`.
- `mitre_summary`: teknik sayısı, taktik dağılımı, Sigma kuralı sayısı, kapsanmayan/engellenen teknikler.
- `detection_priority`: uygulanan adımlardan türetilen, öncelik sırasına göre (`critical` → `high` → `medium`
  → `low`) teknik listesi; her satırda `sigma_status` (`rule_available` veya `manual_detection_required`),
  eksik kontroller, gerekçe. Bu liste yalnızca tatbikat adımlarına aittir; gerçek tespit kanıtı değildir.

HTML tatbikat raporu 1) adımlar, 2) MITRE ATT&CK eşlemesi, 3) tespit önceliği, 4) öncelikli aksiyon planı,
5) mevcut/işleyen kontroller, 6) gerçek doğrulama notu bölümlerini içerir.

Her adım seçiminin:
- `blocked_by`: işaretliyse adımı **engelleyen** kontroller,
- `detected_by`: engel yoksa adımı **tespit eden** kontroller,
- `controls`: o yol için önerilen tüm kontroller
listesi vardır.

Adım sonucu:
- **blocked** — en az bir engelleyen kontrol mevcut; zincir durdurulur (`chain_outcome: blocked`).
- **detected** — engel yok, en az bir tespit kontrolü var; zincir devam eder (`detected_not_blocked`).
- **succeeded** — ilgili kontrol yok; saldırgan adımı tespit edilmeden geçer (`succeeded_undetected`).

Çalışma sonunda risk puanı (0-100; `succeeded=2`, `detected=1`, `blocked=0` ağırlıklı), risk seviyesi/harf notu
ve yalnızca eksik önerilen kontrollerden oluşan **öncelikli aksiyon planı** üretilir. Aksiyon planında her kontrol
için nasıl doğrulanacağı (`verification`) açıklanır.

## API

Tüm POST uçları JSON gövde ister. Onay olmadan yanıt `consent_required` (`status: denied`) olur.

| Metot / Yol | Açıklama |
|---|---|
| `GET /api/drill/status` | Modül durumu, senaryo/kontrol kataloğu, güvenlik notu, yetkili hedefler |
| `GET /api/drill/runs` | Bellekteki tatbikat kayıtları (özet) |
| `POST /api/drill/start` | `scenario`, `target` (varsayılan `92.45.62.51`), `controls` (id→bool), `consent`, `authorized` |
| `POST /api/drill/answer` | `run_id`, `step_id`, `choice`, `consent`, `authorized` |
| `GET /api/drill/run/:id` | Tek çalışmanın tam sentetik durumu |
| `GET /api/drill/report/:id?format=json\|html` | Ayrı tatbikat raporu (JSON veya indirilebilir HTML) |
| `POST /api/drill/reset` | Bellekteki tatbikat kayıtlarını temizler (`consent`+`authorized`) |

### Örnek

```bash
# Durum
curl http://127.0.0.1:4567/api/drill/status

# Başlat (onay + yetki + kapsam içi hedef)
curl -X POST http://127.0.0.1:4567/api/drill/start \
  -H 'Content-Type: application/json' \
  -d '{"scenario":"all","target":"92.45.62.51","controls":{"fido2_passkeys":true,"email_gateway":true},"consent":true,"authorized":true}'

# Adım cevapla
curl -X POST http://127.0.0.1:4567/api/drill/answer \
  -H 'Content-Type: application/json' \
  -d '{"run_id":"dr_xxxxxxxxxx","step_id":"s1","choice":"email_lure","consent":true,"authorized":true}'

# Ayrı tatbikat raporu
curl 'http://127.0.0.1:4567/api/drill/report/dr_xxxxxxxxxx?format=html'
```

Hata durumları: `consent_required`, `target_out_of_scope`, `invalid_scenario`, `invalid_target`,
`run_not_found`, `run_completed`, `step_mismatch`, `choice_required`, `invalid_choice`, `invalid_format`.

## Arayüz

**Saldırı Tatbikatı** sekmesi (`data-tab="drill"`, `public/js/drill.js`) senaryo/hedef seçimi, savunma kontrolü
işaretleme, adım adım seçim, gidişat tablosu, aksiyon planı ve JSON/HTML rapor indirme imkânı verir. Sekme sayısı
51'dir; Bölüm Kılavuzu bu yeni sekmeyi ve Bilgi Toplama / Saldırı Tabanı sekmelerini de içerir.

## Test

```bash
ruby test/attack_drill_test.rb
# veya tüm birim testleri:
ruby test/run_unit_tests.rb
```

Testler ağa çıkmaz, kapsam kontrolünü enjekte eder; onay/kapsam fail-closed davranışını, tüm vektör senaryolarını,
kontrol sanitizasyonunu, adım dallarını, aksiyon planını, ayrı raporu, audit callback'ini ve kanıt havuzuna
yazılmama sözleşmesini doğrular.

## Yasal not

Bu modül yalnızca sentetik masa başı tatbikattır; gerçek saldırı, kimlik avı, OTP/çerez toplama, SIM swap veya
yetkisiz test aracı değildir. Yine de yalnızca yetkili olduğunuz kapsamda ve açık onayla kullanın; `AuthzScope`
dosyanızdaki yetkili hedefler dışına çıkmayın.
