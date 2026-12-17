# 2FA / MFA Defansif Denetim (`mfa_auditor.rb`)

`lib/network_analyzer/mfa_auditor.rb` kullanıcının **kendi hesabına** ait TOTP/otpauth
yapılandırmasını defansif olarak denetler. Dashboard'da **2FA / MFA** sekmesi
(`data-tab="mfa"`) ve `/api/mfa/*` rotalarıyla kullanılır.

## Kapsam ve Sınırlar

- **Yalnızca defansif:** Üçüncü kişi hesaplarına saldırı, kimlik bilgisi toplama, brute-force,
  oturum/hesap ele geçirme veya kod tahmini **yoktur**. Ağa çıkmaz; tüm hesaplama yereldir.
- **Onay kapısı:** `POST /api/mfa/audit` `consent:true` + `authorized:true` ister; onaysız istek
  `consent_required` döner ve denetim çalışmaz.
- **Secret/kod gizliliği:** Girilen secret ve doğrulama kodu yanıta, log'a, audit kaydına veya
  rapora **hiçbir zaman** yazılmaz. API yalnızca türetilmiş ölçümleri (bit uzunluğu, entropi,
  bulgular, skor) döndürür; yanıt `secret_redacted:true` taşır. Audit kaydı yalnızca skor/not/
  bulgu sayısı içerir.
- **Kanıt filtresi:** Yalnızca `status:completed` denetimler `STATE[:mfa_results]` ve
  `STATE[:evidence]['authz']` havuzuna yazılır; hatalı/reddedilen istekler rapora girmez.
  Rapor bölümü sayısı **53** olarak korunur (`Yetki Kapsamı & Kimlik` bölümünde listelenir).
- **Sınırlar:** Secret en az 10 bayt (80 bit), önerilen 20 bayt (160 bit); desteklenen algoritmalar
  SHA1/SHA256/SHA512; hane 6/7/8; periyot 15-120 sn.

## Doğrulama Mantığı

- Base32 çözme (A-Z, 2-7; boşluk/tire yok sayılır, `=` dolgusu kabul edilir).
- `hotp` RFC 4226, `totp` RFC 6238 uyumlu; `self_test` bilinen RFC 4226/6238 test vektörlerini
  doğrular (`GET /api/mfa/status` içinde özet döner).
- İsteğe bağlı kod doğrulaması yalnızca `±1` periyot penceresinde denenir ve sabit zamanlı
  karşılaştırma kullanır; eşleşme sonucu `code_verified`, ofset `code_offset` olarak döner.
- `otpauth://totp/...` URI ayrıştırılır (issuer/account/algorithm/digits/period/secret); URL
  uzunluğu ve URI geçerliliği kontrol edilir.

## Bulgular ve Skor

| Bulgu | Önem | Açıklama |
|---|---|---|
| `secret_below_recommended` | high/medium | Secret 20 bayttan kısa (<16 bayt high) |
| `low_entropy_secret` | high | Benzersiz bayt ≤2 veya tahmini entropi <48 bit |
| `legacy_algorithm_sha1` | low | SHA1 kullanımı |
| `six_digit_code` | info | 6 haneli kod |
| `nonstandard_period` | medium/low | Periyot 30 sn değil |
| `issuer_missing` / `account_label_missing` | low | Etiket eksik |
| `code_mismatch` | medium | Kod ±1 pencerede eşleşmedi |

Skor `100 - (high 30 + medium 15 + low 5)` formülüyle hesaplanır, 0-100 aralığına kırpılır ve
A-F notuna çevrilir. Bu skor hijyen göstergesidir; güvenlik garantisi değildir.

## Uçlar

| Metot | Yol | Açıklama |
|---|---|---|
| GET | `/api/mfa/status` | Motor durumu, sınırlar, RFC öz-test özeti |
| GET | `/api/mfa/playbook` | 10 maddelik defansif öneri listesi |
| POST | `/api/mfa/audit` | `otpauth_uri`/`secret` + parametreler + isteğe bağlı `code`; `consent`+`authorized` |

## API Örnekleri

```bash
curl http://127.0.0.1:4567/api/mfa/status
curl http://127.0.0.1:4567/api/mfa/playbook
curl -X POST http://127.0.0.1:4567/api/mfa/audit \
  -H 'Content-Type: application/json' \
  -d '{"otpauth_uri":"otpauth://totp/Demo:own@example.test?secret=JBSWY3DPEHPK3PXP&issuer=Demo","consent":true,"authorized":true}'
```

## Güvenlik Notu

Kendi hesabınızın 2FA yapılandırmasını güçlendirmek için öneriler: phishing'e dayanıklı
FIDO2/WebAuthn birincil faktör, yeterli entropili secret, tekrar (replay) koruması, hız sınırı,
güvenli kurtarma kodları ve 2FA sıfırlama akışının sıkı denetimi. Şüpheli hesap erişimi
fark ettiyseniz oturumları sonlandırın, parola ve kurtarma kodlarını değiştirin, cihazları
inceleyin ve olayı yetkili ekibe bildirin.

## Test

`ruby test/mfa_audit_test.rb` (Rake: `test_mfa_audit`) RFC vektörlerini, Base32/otpauth
ayrıştırmayı, entropi/bulgu/skoru, kod doğrulamayı ve secret/kod redaksiyonunu çevrimdışı test eder.
