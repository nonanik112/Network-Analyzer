# Saldırı Tabanı (`attack_base.rb`)

NetAnalyzer PRO içindeki **yetkili hedefe karşı zararsız, sınırlı ve okuma amaçlı doğrulama**
modülüdür. "Saldırgan görünümlü" testleri, gerçek zarar veya istismar olmadan güvenli doğrulama
adımlarına dönüştürür: yönetim yüzeyi erişilebilirliği, HTTP metot izinleri, güvenlik başlıkları,
kimliksiz erişim sınırı ve zararsız XSS yansıma kontrolü.

## Güvenlik sınırları

- **Gerçek exploit yoktur:** Exploit, parola brute-force, kimlik bilgisi toplama, phishing,
  oturum çalma, malware, kalıcılık, veri sızdırma, hizmet kesintisi veya yıkıcı işlem içermez.
- **Okuma amaçlı adımlar:** Pasif banner okuma, tek HTTP OPTIONS, tek GET (gövde saklanmaz),
  kimliksiz tek GET ve zararsız `<nxNNNN>` işaretleyiciyle yansıma kontrolü. Script çalıştırılmaz,
  form gönderilmez, `TRACE`/`CONNECT` veya yazma metotları denenmez, çerez/Authorization gönderilmez.
- **Onay ve kapsam kapısı:** Her çalıştırma `consent=true` + `authorized=true` ve `AuthzScope`
  üzerinden `vuln` eylemi için yetkili hedef ister. Onaysız istek `consent_required`
  (`status: denied`), kapsam dışı hedef `target_out_of_scope` döner; ikisi de fail-closed'dır.
  Varsayılan yetkili hedef `config/authorized_scope.json` içindeki `92.45.62.51` adresidir.
- **Metadata engeli:** `169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`, link-local adresler,
  `0.0.0.0`, `255.255.255.255`, `::`, IPv4-mapped link-local adresler ve bilinen cloud metadata
  hostname'leri her durumda `target_blocked` ile reddedilir.
- **Audit:** Onay/ret dahil her deneme `log/authorized_actions.jsonl` dosyasına
  `action: attack_base_run` kaydı olarak yazılır.
- **Kanıt filtresi:** Yalnızca `status: completed` ve `EvidenceStore.recordable_result?` filtresinden
  geçen gerçek yanıtlar `STATE[:attack_results]` altına (en fazla 50 kayıt) yazılır ve raporun
  **Derin Doğrulama (`deep`)** bölümünde gösterilir. Hata/ret kayıtları rapora girmez.
- **53 bölümlük rapor korunur.** AttackBase sonuçları ayrı bölüm açmaz; mevcut `deep`
  bölümünün içinde "Saldırı Tabanı (AttackBase) — Zararsız Doğrulama" alt başlığıyla sunulur.

## Doğrulama adımları (6)

| Adım ID | Adı | MITRE ATT&CK | Kapsam | Sınırlar |
|---|---|---|---|---|
| `admin_surface_probe` | Yönetim Yüzeyi Doğrulama | T1046, T1133 | `vuln` | En fazla 64 port; yalnızca TCP erişilebilirliği + pasif banner; parola/oturum denemesi yok |
| `http_methods_audit` | HTTP Metot İzin Denetimi | T1595.002 | `vuln` | Tek OPTIONS; `Allow` başlığı okunur; `TRACE`/`CONNECT`/yazma istenmez |
| `security_header_audit` | Güvenlik Başlığı ve Çerez Bayrağı Denetimi | T1595.002, T1592.002 | `vuln` | Tek GET; başlık/çerez bayrakları değerlendirilir; gövde saklanmaz |
| `auth_boundary_probe` | Kimlik Sınırı Gözlemi | T1595.002 | `vuln` | Tek kimliksiz GET; 2xx / 401-403-407 / login yönlendirmesi sınıflandırılır |
| `xss_reflection_check` | Zararsız XSS Yansıma Kontrolü | T1595.002, T1190 | `vuln` | Zararsız `<nxNNNN>` işaretleyicisi; en fazla 12 parametre; payload çalıştırılmaz |
| `tls_configuration_audit` | TLS Yapılandırma Denetimi | T1595.002, T1596.003 | `vuln` | Tek TLS el sıkışması; uzlaşılan protokol/şifre, sertifika konu/düzenleyici/SAN/tarih/anahtar boyutu, hostname eşleşmesi; zincir doğrulanmaz, eski protokol taraması yapılmaz |

"Yansıma yok" veya güvenlik başlığı eksikliği tek başına istismar edilebilirlik kanıtı değildir;
tüm yansıma istekleri başarısız olursa sonuç `status: error` döner ve kanıt sayılmaz.

### Kanıt kalitesi ve yanlış pozitif ayrımı

Tamamlanan her gerçek yanıt `confidence`, `manual_verification_required`, `false_positive_notes` ve
`evidence_quality` (`level`, `basis`, `limitations`) alanlarıyla döner; katalogdaki her adım ayrıca
`false_positive_note` açıklamasını taşır ve raporun Derin Doğrulama bölümünde gösterilir. TLS
denetiminde sertifika zinciri doğrulanmaz; ortadaki vekil/CDN veya yanlış istemci saati bulguları
etkileyebilir. Hata/ret yanıtları `confidence:"none"` ile işaretlenir ve rapora girmez.

## API

| Metot / Yol | Açıklama |
|---|---|
| `GET /api/attack/status` | Motor durumu, adım kataloğu, yetkili hedefler, yasak yetenek listesi (`simulated:false`, `safe_mode:true`, `non_destructive:true`) |
| `GET /api/attack/playbook` | Statik iş akışı ve adım açıklamaları; ağa çıkmaz |
| `GET /api/attack/results` | Oturumdaki tamamlanan gerçek doğrulama kayıtları (en fazla 50) |
| `POST /api/attack/run` | `action`, `target`, `params`, `consent`, `authorized` ile zararsız doğrulama çalıştırır |

### Örnek

```bash
curl http://127.0.0.1:4567/api/attack/status

curl -X POST http://127.0.0.1:4567/api/attack/run \
  -H 'Content-Type: application/json' \
  -d '{"action":"http_methods_audit","target":"92.45.62.51","params":{"scheme":"http","path":"/"},"consent":true,"authorized":true}'

curl -X POST http://127.0.0.1:4567/api/attack/run \
  -H 'Content-Type: application/json' \
  -d '{"action":"security_header_audit","target":"92.45.62.51","params":{"scheme":"http","port":"80","path":"/"},"consent":true,"authorized":true}'
```

Hata durumları: `consent_required`, `unknown_action`, `invalid_target`, `target_blocked`,
`target_out_of_scope`, `invalid_scheme`, `admin_surface_failed`, `http_options_failed`,
`http_header_audit_failed`, `auth_boundary_failed`, `xss_reflection_failed`,
`tls_handshake_failed`, `tls_connection_failed`, `tls_audit_failed`, `attack_base_error`.

## Arayüz

**Saldırı Tabanı** sekmesi (`data-tab="attack"`, `#p-attack`, `public/js/attack.js`) adım/hedef
seçimi, HTTP/yönetim parametreleri, iki ayrı onay kutusu (`consent` + `authorized`), gerçek API
yanıtı ve oturum kayıtları panelini sunar. Sekme sayısı 51'dir; Bölüm Kılavuzu bu sekmeyi de içerir.

## Test

```bash
ruby test/attack_base_test.rb
# veya tüm birim testleri:
ruby test/run_unit_tests.rb
```

Testler ağa çıkmaz; onay/yetki/kapsam fail-closed davranışını, metadata/link-local engelini,
audit callback'ini, adım kataloğunu, yasak yeteneklerin bulunmadığını ve hatalı girdi dönüşlerini
doğrular.

## Yasal not

Bu modül yalnızca yazılı test izni bulunan hedeflerde kullanılmalıdır. Gerçek üçüncü kişilere karşı
izinsiz güvenlik testi yasa dışıdır; `AuthzScope` kapsamı dışına çıkmayın. Modül bilinçli olarak
exploit, brute-force, kimlik avı, oturum çalma, kalıcılık ve veri sızdırma yetenekleri içermez.
