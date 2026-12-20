# Farkındalık Amaçlı Phishing Tatbikatı (`phishing_awareness.rb`)

`lib/network_analyzer/phishing_awareness.rb` yalnızca **kurum içi farkındalık simülasyonu**
içindir. Parola, OTP, oturum çerezi veya herhangi bir kişisel veri **toplamaz**; sahte bir
giriş formu göstermez. Tıklama sonuçları yalnızca **departman düzeyinde toplam** olarak
raporlanır, bireysel kırılganlık raporu üretilmez.

Dashboard'da yeni bir sekme açılmaz (51 sekme ve 53 rapor bölümü sözleşmesi korunur); panel
**Compliance** sekmesindeki "Farkındalık Amaçlı Phishing Tatbikatı" alt panelinde
(`#defense-phishing-panel`) ve sonuçlar raporun `tests` bölümünde gösterilir.

## Güvenlik sınırları

- **Kimlik bilgisi/veri toplama yok:** Eğitim sayfasında form, giriş alanı, çerez toplama,
  izleme betiği veya üçüncü taraf kaynağı bulunmaz. Token yalnızca kampanya + departman
  eşlemesini çözer; yanıt yalnızca eğitim sayfasıdır.
- **Marka/kişi taklidi yok:** Önceden tanımlı 3 nötr şablon (`link_check`,
  `attachment_check`, `payment_check`) kullanılır; dışarıdan HTML/şablon yüklenmez.
- **Yalnızca izinli alıcılar:** Alıcılar yönetici tarafından yüklenir ve
  `config/phishing_allowlist.json` içindeki `allowed_domains` veya `allowed_recipients`
  listesiyle eşleşmelidir. Kapsam dışı alıcı `recipient_not_allowlisted` ile reddedilir.
- **Kendi test alan adı:** Gönderici alan adı `own_test_domain` (varsayılan
  `farkındalik.test`, ayrılmış `.test` alan adı) ile aynı olmak zorundadır; uyuşmazsa
  `smtp_from_domain_not_allowed` döner.
- **Onay ve kapsam kapısı:** Kampanya oluşturma `consent=true` + `authorized=true` ve
  `AuthzScope.authorized?(host, 'phishing')` ister. Kapsam denetleyici yoksa veya kapsam dışıysa
  `scope_check_unavailable` / `target_out_of_scope` ile fail-closed reddedilir.
- **Hız ve sayı sınırı:** `max_recipients_per_campaign` (varsayılan 50, kodda sert üst sınır
  500) ve `max_sends_per_minute` (varsayılan 20, sert üst sınır 120) uygulanır; gönderim
  aralığı en az `60 / rate` saniyedir.
- **Gerçek veri kuralı:** SMTP yapılandırılmadıysa ve özel bir gönderici sağlanmadıysa
  kampanya `unavailable` durumunda kalır; sahte "gönderildi" sonucu üretilmez. Hata/iptal/ret
  durumları EvidenceStore'a yazılmaz. Yalnızca `status=completed` kampanyalar
  `EvidenceStore.recordable_result?` filtresinden geçerek `phishing` kanıtına ve rapora girer.
- **Audit:** Kampanya oluşturma, iptal, eğitim bağlantısı tıklaması (bilinmeyen token dahil)
  `log/authorized_actions.jsonl` dosyasına yazılır.
- **KVKK ve hukuk:** Tatbikat öncesi kurum içi bilgilendirme, veri minimizasyonu (yalnızca
  kurumsal e-posta + departman) ve KVKK aydınlatma/çalışan ilişkisi değerlendirilmelidir.
  `92.45.62.51` gibi dış hedefler için sahip tarafından verilmiş yazılı yetki/ROE ve
  TCK 243-244 değerlendirmesi gerekir; `config/authorized_scope.json` teknik bir kapıdır,
  yasal izin değildir.

## Yapılandırma (`config/phishing_allowlist.json`)

```json
{
  "allowed_domains": ["farkindalik.test"],
  "own_test_domain": "farkindalik.test",
  "from_address": "farkindalik@farkindalik.test",
  "allowed_recipients": [],
  "max_recipients_per_campaign": 50,
  "max_sends_per_minute": 20
}
```

SMTP ayarları yalnızca sunucu ortamından okunur (API/UI'dan parola alınmaz):

- `NETANALYZER_PHISHING_SMTP_HOST`
- `NETANALYZER_PHISHING_SMTP_PORT` (varsayılan 587)
- `NETANALYZER_PHISHING_SMTP_FROM`
- `NETANALYZER_PHISHING_SMTP_USER`
- `NETANALYZER_PHISHING_SMTP_PASSWORD`
- `NETANALYZER_PHISHING_SMTP_AUTH`
- `NETANALYZER_PHISHING_SMTP_STARTTLS` (`false` ile kapatılabilir)

## Akış

1. `POST /api/phishing/campaigns` ile alıcı listesi (`recipients` dizisi veya satır başına
   `eposta, departman` biçiminde `recipients_text`), şablon ve eğitim sayfası `base_url`
   verilir. Her alıcı için `SecureRandom.urlsafe_base64(24)` ile opak, benzersiz bir token
   üretilir.
2. `POST /api/phishing/campaigns/:id/send` kampanyayı kuyruktan gerçek SMTP oturumuyla
   gönderir; hız sınırına uyar. İptal `POST /api/phishing/campaigns/:id/cancel` ile yapılır.
3. Alıcı bağlantıya tıklarsa `GET /phishing/education/:token` yalnızca "Bu bir güvenlik
   tatbikatıydı" başlıklı, form içermeyen, CSP korumalı eğitim sayfasını açar ve departman
   tıklama sayacını artırır. Sayfa hiçbir veri istemez/toplamaz.
4. Kampanya özeti `departments` dizisinde yalnızca departman adı, gönderim ve tıklama
   sayıları/oranını döndürür (`email` alanı listede bireysel sonuç olarak sunulmaz).

## Uçlar

| Metot | Yol | Açıklama |
|---|---|---|
| GET | `/api/phishing/status` | Modül durumu, allowlist, sınırlar, güvenlik notu |
| GET | `/api/phishing/templates` | Nötr şablon listesi |
| GET | `/api/phishing/campaigns` | Kampanya özetleri (departman toplamı) |
| GET | `/api/phishing/campaigns/:id` | Tek kampanya özeti |
| POST | `/api/phishing/campaigns` | Kampanya oluştur (`consent`+`authorized`) |
| POST | `/api/phishing/campaigns/:id/send` | Gönderimi başlat (`consent`+`authorized`) |
| POST | `/api/phishing/campaigns/:id/cancel` | İptal et |
| GET | `/phishing/education/:token` | Form/veri toplamayan eğitim sayfası |

## API örnekleri

```bash
curl http://127.0.0.1:4567/api/phishing/status
curl http://127.0.0.1:4567/api/phishing/templates

curl -X POST http://127.0.0.1:4567/api/phishing/campaigns \
  -H 'Content-Type: application/json' \
  -d '{"template":"link_check","recipients_text":"ali@farkindalik.test, Muhasebe\nayse@farkindalik.test, IK","base_url":"http://127.0.0.1:4567","consent":true,"authorized":true}'

curl -X POST http://127.0.0.1:4567/api/phishing/campaigns/<campaign_id>/send \
  -H 'Content-Type: application/json' -d '{"consent":true,"authorized":true}'

curl http://127.0.0.1:4567/api/phishing/campaigns
```

Kampanya oluşturma onaysız çağrılırsa `consent_required`, kapsam dışı alıcıda
`recipient_not_allowlisted`, kapsam dışı alan adında `target_out_of_scope`, SMTP yoksa
`unavailable` döner. Sahte gönderim/başarı üretilmez.

## Test

`ruby test/phishing_awareness_test.rb` (Rake: `test_phishing_awareness`) allowlist/onay/kapsam
kapılarını, alıcı doğrulamayı, opak token üretimini, formsuz eğitim sayfasını, departman
toplamını, hız sınırını, iptal/`unavailable` durumunu ve audit kaydını çevrimdışı doğrular.
