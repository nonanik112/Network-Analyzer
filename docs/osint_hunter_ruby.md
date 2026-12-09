# OsintHunter (Ruby uyarlaması)

Amaç: [letox4/OsintHunter](https://github.com/letox4/OsintHunter) projesinin işlevlerini **görünüm kopyalamadan**, Ruby + Sinatra API ve web arayüzü sekmesi olarak sunmak. Üçüncü taraf kaynaklara gerçek istek gider; bu yüzden her çalıştırma açık onay ister.

> **Lisans / atıf:** Özgün proje MIT lisanslıdır. Bu uyarlama aynı işlevleri Ruby ile yeniden uygular; kaynak kod, site listesi veya görsel varlık kopyalanmamıştır. Özgün proje: `https://github.com/letox4/OsintHunter`.

## Modüller

| Modül | Girdi | Ne yapar |
|---|---|---|
| `username` | kullanıcı adı | `config/osint_sites.json` içindeki 42 sitede profil arar. Soft-404, bot challenge ve ana sayfaya yönlendirme ayıklanır. |
| `domain` | alan adı | DNS (A/AAAA/MX/NS/TXT/CNAME/SOA), RDAP, sertifika şeffaflığı (Cert Spotter + crt.sh + HackerTarget), TLS sertifikası, HTTP güvenlik başlıkları, SPF/DMARC/DKIM. |
| `ip` | IPv4/IPv6 | RDAP, PTR, RIPE Stat + ipinfo (ASN/prefix/anycast), ip-api (konum/ISP), opsiyonel AbuseIPDB/Shodan/VirusTotal. Özel/ayrılmış adresler reddedilir. |
| `email` | e-posta | MX/A, SPF/DMARC/DKIM, Gravatar, Kickbox disposable, opsiyonel HIBP/EmailRep. |
| `websearch` | arama sorgusu | Serper → Brave → DuckDuckGo HTML sırasıyla; hangisi yapılandırıldıysa. |
| `person` | ad soyad (+ konum/şirket) | Web araması + sonuçlardan türetilen kullanıcı adı adayları (**doğrulanmamış** olarak işaretlenir). |

## API uçları

| Yöntem | Uç | Açıklama |
|---|---|---|
| GET | `/api/osinthunter/status` | Modüller, site sayısı, hangi opsiyonel anahtarlar var. Ağ isteği yapmaz. |
| GET | `/api/osinthunter/result/:id` | Sonucu kimliğine göre getirir (bellekte, son 200). |
| GET | `/api/osinthunter/recent?limit=20` | Son sonuçların özeti. |
| POST | `/api/osinthunter/username` | `{"value":"torvalds","consent":true,"authorized":true,"options":{"limit":25}}` |
| POST | `/api/osinthunter/domain` | `{"value":"example.com","consent":true,"authorized":true}` |
| POST | `/api/osinthunter/ip` | `{"value":"8.8.8.8","consent":true,"authorized":true}` |
| POST | `/api/osinthunter/email` | `{"value":"ornek@example.com","consent":true,"authorized":true}` |
| POST | `/api/osinthunter/websearch` | `{"value":"ruby programming language","consent":true,"authorized":true,"options":{"limit":10}}` |
| POST | `/api/osinthunter/person` | `{"value":"Linus Torvalds","consent":true,"authorized":true,"options":{"location":"Portland","company":"Linux Foundation"}}` |

### Onay kapısı

- `consent: true` **ve** `authorized: true` birlikte yoksa `status:"error", error:"consent_required"`.
- Her başarılı/başarısız çalıştırma `AuthzScope.audit_action` ile `log/authorized_actions.jsonl` dosyasına yazılır (modül, hedef, durum, süre).
- Arayüzde onay kutusu işaretlenmeden **Sorgula** butonu etkinde değildir.

### Fail-closed davranış

- Kaynak erişilemez / timeout / HTTP 5xx → `status:"unavailable"` + kısa `reason`.
- Bot koruması, challenge sayfası, ana sayfaya yönlendirme → `unknown` (asla `found` değil).
- JSON parse edilemezse → `error`, sahte alan üretilmez.
- DNS kaydı yoksa bu bir **olgu** olarak `observations` içinde görünür; “güvenli” hükmü verilmez.
- Özel/loopback/link-local IP → `private_or_reserved_target`.
- Geçersiz girdi → `invalid_ip`, `invalid_email`, `invalid_username`, `invalid_domain`, `value_required`.

Tüm yanıtlar `simulated:false` taşır.

## Veri kaynakları

| Kaynak | Kullanım | Anahtar |
|---|---|---|
| Doğrudan `domain:443` | TLS sertifikası (subject/issuer/SAN/süre/protokol) | — |
| `rdap.org` | Domain/IP kayıt bilgisi | — |
| `api.certspotter.com`, `crt.sh`, `api.hackertarget.com` | Sertifika şeffaflığı, alt alan adı gözlemi | — |
| `stat.ripe.net`, `ipinfo.io` | ASN, prefix, anycast, organizasyon | — |
| `ip-api.com` | Konum, ISP, hosting/proxy işaretleri | — |
| `gravatar.com`, `open.kickbox.com` | Profil varlığı, tek kullanımlık adres | — |
| `serper.dev`, `api.search.brave.com`, `html.duckduckgo.com` | Web/kişi araması | `SERPER_API_KEY`, `BRAVE_API_KEY` |
| `haveibeenpwned.com` | Sızıntı kontrolü | `HIBP_API_KEY` veya `NETANALYZER_HIBP_API_KEY` |
| `api.abuseipdb.com`, `api.shodan.io`, `virustotal.com` | IP itibarı / açık servis | `ABUSEIPDB_API_KEY`, `SHODAN_API_KEY`, `VIRUSTOTAL_API_KEY` |
| `api.emailrep.io` | E-posta itibarı | `EMAILREP_API_KEY` (anahtarsız API kapalı) |

`bgpview.io` DNS'te çözülmediği için BGP kaynağı RIPE Stat + ipinfo ile değiştirildi. `crt.sh` sık 502 döndürdüğü için üç CT kaynağı paralel çalışır; en az biri yanıt verirse sonuç `ok`.

## Harita

IP modülünde `ip-api` enlem/boylam döndürürse sonuç kartına **offline dünya haritası** eklenir:

- Veri: Natural Earth 110m land (public domain), `public/js/worldmap.js` içine gömülü.
- Çizim: `public/js/osintmap.js` — equirectangular projeksiyon, sürükle/tekerlek zoom, `PNG` indirme.
- **Dış tile/CDN isteği yoktur**; hedef koordinatı üçüncü bir harita servisine gönderilmez.
- `lat/lon` yoksa harita çizilmez; “konum bulunamadı” bilgisi gösterilir.

## Web arayüzü

Üst menüde **🧭 OsintHunter** sekmesi:

- Mod seçici, hedef alanı, limit, kişi araması için konum/şirket.
- Onay kutusu; işaretlenmeden sorgu gönderilmez.
- Sonuçlar modüle özel kartlarla render edilir (profil linkleri, DNS/RDAP/CT/TLS blokları, ASN/geo, harita, e-posta kimlik doğrulama).
- Sağdaki konsol son yanıtın ham JSON'unu gösterir; `Durum` butonu `/api/osinthunter/status` çağırır.
- Tüm çıktı HTML-escape edilir; bağlantılarda yalnızca `http(s)` kabul edilir.

## Rapor entegrasyonu

`/api/report/generate` çıktısına son 20 OsintHunter sonucu `osint_hunter` alanı olarak eklenir (JSON ve HTML).

## Ortam değişkenleri

| Değişken | Etki |
|---|---|
| `NETANALYZER_OSINT_SITES` | Alternatif site listesi yolu. |
| `SERPER_API_KEY` / `BRAVE_API_KEY` | Web/kişi aramasında birincil sağlayıcı. |
| `HIBP_API_KEY` veya `NETANALYZER_HIBP_API_KEY` | E-posta sızıntı kontrolü. |
| `ABUSEIPDB_API_KEY`, `SHODAN_API_KEY`, `VIRUSTOTAL_API_KEY` | IP zenginleştirme. |
| `EMAILREP_API_KEY` | E-posta itibarı. |
| `GITHUB_TOKEN` | GitHub API hız limitini yükseltir. |

Anahtar yoksa ilgili kaynak `unavailable` döner; çekirdek modüller anahtarsız çalışır.

## Örnek

```bash
# durum
curl http://127.0.0.1:4567/api/osinthunter/status

# kullanıcı adı
curl -X POST http://127.0.0.1:4567/api/osinthunter/username \
  -H 'Content-Type: application/json' \
  -d '{"value":"torvalds","consent":true,"authorized":true,"options":{"limit":25}}'

# IP + harita verisi
curl -X POST http://127.0.0.1:4567/api/osinthunter/ip \
  -H 'Content-Type: application/json' \
  -d '{"value":"8.8.8.8","consent":true,"authorized":true}'

# son sonuçlar
curl 'http://127.0.0.1:4567/api/osinthunter/recent?limit=10'
```

## Bilinen sınırlar

- Instagram, npm, PyPI, Reddit, Codeforces gibi siteler bot koruması döndürür → `unknown`. Sahte `found` üretilmez.
- Pinterest/TikTok/Threads güvenilir ayrım vermediği için site listesinden çıkarıldı.
- Anahtarlı servisler (HIBP, AbuseIPDB, Shodan, VirusTotal, Serper, Brave, EmailRep) anahtar yoksa canlı test edilemez; kod yolları fail-closed.
- Kişi aramasında türetilen kullanıcı adları **doğrulanmamıştır**; `username` modülü ile ayrıca doğrulanmalıdır.
