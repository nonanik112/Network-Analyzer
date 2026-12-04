# OSINT / Exposure Audit

Amaç: **kendi** IP/domain/e-posta/tarayıcı maruziyetini gerçek verilerle ölçmek ve “IP ile hack” iddialarını kanıta dayalı olarak ayırmak.

## Kapsam sınırı (değişmez)

- Yalnızca operatörün kendi varlıkları: kendi genel IP’si, kendi domain’i, kendi aldığı e-posta, kendi tarayıcısı.
- Üçüncü bir kişinin IP’sini/konumunu çıkaran uç **yoktur**. Telefon numarası, sosyal medya kullanıcı adı, sohbet katılımcısı gibi hedefler kabul edilmez.
- Genel IP/domain hedefleri şu durumlarda kabul edilir: `config/osint_assets.json` allowlist’inde, kendi genel IP’nize çözülüyor veya özel/loopback adres. Aksi halde `status:"error", reason:"refused_not_self_asset"`.
- Modül “IP tespit aracı” değil, **kendi maruziyetini görme** aracıdır. Bir web sitesinin sizin hakkınızda ne gördüğünü gösterir; başkasını izlemez.

## Uçlar

| Yöntem | Uç | Girdi | Açıklama |
|---|---|---|---|
| GET | `/api/osint/status` | — | Yetenekler, allowlist, HIBP anahtarı var mı. Ağ isteği yapmaz. |
| POST | `/api/osint/self-ip` | `{"force":true}` | `ipify`, `ifconfig.co`, `icanhazip` üzerinden genel IP; uzlaşma + tutarsızlık. RDAP + ipwho.is zenginleştirme. |
| POST | `/api/osint/dns-resolver` | — | `edns.ip-api.com` resolver + Cloudflare trace çıkış IP/WARP. |
| GET | `/api/osint/leak-config` | — | STUN sunucuları ve tarayıcı notu. |
| POST | `/api/osint/dns-posture` | `{"domain":"..."}` | DoH ile SPF/DMARC/DKIM/MX/MTA-STS/TLS-RPT/BIMI/DNSKEY. |
| POST | `/api/osint/mail-headers` | `{"raw":"..."}` | Yerel başlık analizi; ağ isteği yok. |
| GET | `/api/osint/client-view` | — | Bu isteğin sunucuda görünen alanları (IP, UA, dil, referer). |
| POST | `/api/osint/exposure` | `{"ip":"...","domain":"...","email":"...","consent":true}` | RDAP, Shodan InternetDB, crt.sh (başarısızsa Cert Spotter), opsiyonel HIBP. |
| GET | `/api/osint/playbook` | — | WhatsApp/e-posta/canlı sohbet olay rehberi; `advisory:true`. |
| POST | `/api/osint/audit` | `{"checks":["self_ip","dns_resolver","playbook"]}` | Toplu çalıştırma; her kontrol kendi durumunu taşır. |

## Veri kaynakları

| Kaynak | Kullanım | Not |
|---|---|---|
| `api.ipify.org`, `ifconfig.co`, `icanhazip.com` | Genel IP | En az biri yanıt vermezse o kaynak `unavailable`; hiçbiri yoksa IP uydurulmaz. |
| `ipwho.is`, `rdap.org` | ASN/org/ülke, kayıt sahibi | Üçüncü taraf gerçek yanıtı. |
| `cloudflare-dns.com/dns-query`, `dns.google/resolve` | DoH kayıtları | İlki başarısızsa ikincisi denenir. |
| `edns.ip-api.com`, `www.cloudflare.com/cdn-cgi/trace` | Resolver/çıkış izi | Kesin “sızıntı” hükmü üretilmez. |
| `internetdb.shodan.io` | Açık port/CVE gözlemi | 404 = kayıt yok (güvenli değil). |
| `crt.sh`, `api.certspotter.com` | Sertifika şeffaflık logları | crt.sh yanıt vermezse Cert Spotter denenir; ikisi de yoksa `unavailable`. Alt alan adı keşfi iddiası değil. |
| `haveibeenpwned.com` | Sızıntı kontrolü | `NETANALYZER_HIBP_API_KEY` + `consent:true` gerekir. |

## Fail-closed

- Kaynak yok / timeout / TLS hatası → `status:"unavailable"`.
- JSON parse edilemez → `status:"error", reason:"parse_error"`.
- Hedef kendi varlığı değil → `reason:"refused_not_self_asset"`.
- Shodan 404 → `status:"no_record"`; “temiz” denmez.
- DNS kaydı yok → `observations` içinde olgu; `compliance_decision:"not_evaluated"`.
- E-posta analizi → `verdict.status:"not_claimed"`; kimlik/atıf yapılmaz.

Her yanıt `simulated:false` ve `self_only:true` taşır.

## E-posta başlık analizi ne söyler, ne söylemez

Söyler: Received zinciri, SPF/DKIM/DMARC sonuçları, Reply-To/Return-Path/Message-ID uyumsuzluğu, 1x1/gizli görsel adayları, uzak görsel sayısı, bağlantı alan adları, ek dosya adları.

Söylemez: gönderenin cihaz IP’si. Webmail istemcileri istemci IP’sini genellikle kaldırır; Received IP’leri relay/mail sunucusudur. Bu yüzden `sender_ip_observable:false` ve `sender_ip_note` her zaman döner.

## Olay rehberi (playbook)

`GET /api/osint/playbook` üç senaryo içerir: WhatsApp/Web oturum ele geçirme, e-posta oltalama/izleme, canlı sohbet/sosyal platform. Her senaryoda `likely_vectors`, `how_to_verify`, `containment`, `evidence` listelenir. `case_specific_attribution:"not_attributed"` — olaya özel suçlama yapılmaz.

## Gizlilik

- `client_view` verisi yalnızca yanıt içinde döner, diske yazılmaz.
- Mail başlığı yalnızca bellekte işlenir.
- HIBP sorgusu yalnızca açık `consent:true` ile çalışır.
- Allowlist dosyası `config/osint_assets.json`; depoya girmez (`config/osint_assets.example.json` örnektir).
