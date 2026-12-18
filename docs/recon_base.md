# Bilgi Toplama Tabanı (`recon_base.rb`)

NetAnalyzer PRO içindeki **gerçek, sınırlı ve salt-okunur** keşif modülüdür. Amaç, yazılı yetki
kapsamındaki bir hedefin isim, port, servis, HTTP ve TLS yüzeyini **kanıta dayalı** biçimde
çıkarmaktır. Sahte/sabit sonuç üretmez; yanıt yoksa açık hata veya boş gözlem döner.

## Güvenlik sınırları

- **Salt okunur:** DNS sorguları, TCP connect denemeleri, sunucunun kendiliğinden gönderdiği pasif
  banner okuma, tek HTTP HEAD (gerekirse GET) ve TLS el sıkışması. HTTP yanıt gövdesi kaydedilmez.
- **Yazma/kimlik/exploit yok:** Form gönderimi, kimlik denemesi, parola toplama, dosya yükleme, yazma
  metodu, exploit, kalıcılık, veri sızdırma veya hizmet kesintisi içermez.
- **Onay ve kapsam kapısı:** Her çalıştırma `consent=true` + `authorized=true` ve `AuthzScope`
  üzerinden `scan` eylemi için yetkili hedef ister. Onaysız istek `consent_required`
  (`status: denied`), kapsam dışı hedef `target_out_of_scope` döner; ikisi de fail-closed'dır.
  Varsayılan yetkili hedef `config/authorized_scope.json` içindeki `92.45.62.51` adresidir.
- **Metadata engeli:** `169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`, link-local adresler,
  `0.0.0.0`, `255.255.255.255`, `::`, IPv4-mapped link-local adresler ve bilinen cloud metadata
  hostname'leri her durumda `target_blocked` ile reddedilir.
- **Audit:** Onay/ret dahil her deneme `log/authorized_actions.jsonl` dosyasına
  `action: recon_base_run` kaydı olarak yazılır.
- **Kanıt filtresi:** Yalnızca `status: completed` ve `EvidenceStore.recordable_result?` filtresinden
  geçen gerçek yanıtlar `STATE[:recon_results]` altına (en fazla 50 kayıt) yazılır ve raporun
  **Derin Doğrulama (`deep`)** bölümünde gösterilir. Hata/ret/erişilemezlik kayıtları rapora girmez.
- **53 bölümlük rapor korunur.** ReconBase sonuçları ayrı bölüm açmaz; mevcut `deep`
  bölümünün içinde "Bilgi Toplama Tabanı (ReconBase)" alt başlığıyla sunulur.

## Keşif adımları (6)

| Adım ID | Adı | MITRE ATT&CK | Kapsam | Sınırlar |
|---|---|---|---|---|
| `dns_records` | DNS Kayıt Numaralandırma | T1590.002, T1596.001 | `scan` | Domain için A/AAAA/CNAME/MX/NS/TXT; IP için PTR; salt okunur |
| `email_hygiene` | E-posta Kimlik Doğrulama Hijyeni | T1590.002, T1596.001 | `scan` | Yalnızca TXT sorguları: SPF, `_dmarc`, yaygın/verilen DKIM seçicileri (en fazla 12), `_mta-sts`, `_smtp._tls`; e-posta gönderimi/SMTP yok; karar değil gözlem |
| `port_discovery` | TCP Port Keşfi | T1046 | `scan` | En fazla 128 port, 20 eşzamanlı bağlantı; yalnızca TCP connect |
| `service_banner` | Servis Banner Toplama | T1046, T1595.002 | `scan` | Yalnızca sunucunun kendiliğinden gönderdiği ilk 256 bayt (en fazla 200 karakter) |
| `http_fingerprint` | HTTP Başlık Parmak İzi | T1595.002, T1592.002 | `scan` | Tek HEAD (405/501'de tek GET); yalnızca whitelist başlıklar; gövde saklanmaz |
| `tls_fingerprint` | TLS Sertifika Parmak İzi | T1596.003, T1595.002 | `scan` | El sıkışma + sertifika okuma; zincir/hostname doğrulaması yapılmaz, uygulama verisi gönderilmez |

Adımlar `GET /api/recon/status` yanıtında `actions`, `workflow`, `blocked_ips` ve
`forbidden_capabilities` ile listelenir. İş akışı: kapsam/onay → DNS/e-posta hijyeni → port/banner →
HTTP/TLS → bulguları Saldırı Tabanı ile zararsız biçimde doğrulama.

### Kanıt kalitesi ve yanlış pozitif ayrımı

Tamamlanan her gerçek yanıt `confidence` (`high`/`medium`/`low`), `manual_verification_required`,
`false_positive_notes` (yanlış pozitif nedenleri) ve `evidence_quality` (`level`, `basis`,
`limitations`) alanlarıyla birlikte döner ve raporun Derin Doğrulama bölümündeki "kanıt kalitesi ve
yanlış pozitif ayrımı" tablosunda gösterilir. Hata/ret yanıtları `confidence:"none"` ile
işaretlenir, kanıt sayılmaz ve rapora girmez. E-posta hijyeni `compliance_decision:"not_evaluated"`
döner; DKIM seçici bulunmaması veya kayıt yokluğu tek başına kötüye kullanım kanıtı değildir.

`params` alanları adıma göre `timeout`, `ports`, `scheme`, `port`, `path` ve `selectors`
(e-posta hijyeni için virgülle DKIM seçicileri) taşır.

## API

| Metot / Yol | Açıklama |
|---|---|
| `GET /api/recon/status` | Motor durumu, adım kataloğu, yetkili hedefler, güvenlik sınırları (`simulated:false`, `real_execution:true`) |
| `GET /api/recon/playbook` | Statik iş akışı ve adım açıklamaları; ağa çıkmaz |
| `GET /api/recon/results` | Oturumdaki tamamlanan gerçek keşif kayıtları (en fazla 50) |
| `POST /api/recon/run` | `action`, `target`, `params`, `consent`, `authorized` ile gerçek keşif çalıştırır |

`POST /api/recon/run` gövdesi: `action` zorunlu; `target` yetkili IP/hostname (varsayılan
`92.45.62.51`); `params` adıma göre `timeout`, `ports`, `scheme`, `port`, `path`, `selectors`
alanlarını taşır.

### Örnek

```bash
curl http://127.0.0.1:4567/api/recon/status

curl -X POST http://127.0.0.1:4567/api/recon/run \
  -H 'Content-Type: application/json' \
  -d '{"action":"port_discovery","target":"92.45.62.51","params":{"ports":"22,80,443","timeout":"1"},"consent":true,"authorized":true}'

curl -X POST http://127.0.0.1:4567/api/recon/run \
  -H 'Content-Type: application/json' \
  -d '{"action":"http_fingerprint","target":"92.45.62.51","params":{"scheme":"http","port":"80","path":"/"},"consent":true,"authorized":true}'
```

Hata durumları: `consent_required`, `unknown_action`, `invalid_target`, `target_blocked`,
`target_out_of_scope`, `invalid_ports`, `invalid_scheme`, `dns_query_failed`, `port_discovery_failed`,
`banner_failed`, `http_request_failed`, `tls_handshake_failed`, `recon_base_error`.

## Arayüz

**Bilgi Toplama Tabanı** sekmesi (`data-tab="recon"`, `#p-recon`, `public/js/recon.js`) adım/hedef
seçimi, parametre alanları, iki ayrı onay kutusu (`consent` + `authorized`), gerçek API yanıtı ve
oturum kayıtları panelini sunar. Sekme sayısı 51'dir; Bölüm Kılavuzu bu sekmeyi de içerir.

## Test

```bash
ruby test/recon_base_test.rb
# veya tüm birim testleri:
ruby test/run_unit_tests.rb
```

Testler ağa çıkmaz; onay/yetki/kapsam fail-closed davranışını, metadata/link-local engelini,
audit callback'ini, adım kataloğunu, hatalı girdi dönüşlerini ve kapsam dışı hedefin hiçbir ağ
çağrısına dönüşmediğini doğrular.

## Yasal not

Yalnızca sahibi olduğunuz veya yazılı test izni bulunan hedeflerde kullanın. Gerçek üçüncü kişilere
karşı izinsiz keşif yasa dışıdır; `AuthzScope` kapsamı dışına çıkmayın ve onay kutularını yalnızca
gerçekten yetkili olduğunuz testlerde işaretleyin.
