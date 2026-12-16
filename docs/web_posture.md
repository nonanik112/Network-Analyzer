# Web Duruşu (Posture) Denetimi

Amaç: Gerçek HTTP/TLS yanıtlarından bir web hedefinin **gözlenebilir yapılandırma duruşunu** çıkarmak. Yalnızca yerel araçta, yetkili hedeflere karşı çalışır.

## Ne yapar

- `GET` ile sayfayı çeker (en fazla 3 yönlendirme takip edilir).
- TLS varsa sertifika zincirini **gerçekten doğrular** (`VERIFY_PEER` + sistem CA deposu), konu/issuer/SAN/geçerlilik ve eski TLS sürümlerini okur.
- `OPTIONS` ve `TRACE` ile bildirilen HTTP metodlarını kontrol eder. **Yazma/gönderme/kimlik denemesi yapılmaz.**
- Güvenlik başlıkları: HSTS (max-age/includeSubDomains/preload), CSP, X-Frame-Options/frame-ancestors, X-Content-Type-Options, Referrer-Policy, Permissions-Policy.
- Cookie bayrakları (Secure/HttpOnly/SameSite/Domain/Path) — değerler `[redacted]`.
- CORS duruşu (wildcard, credentials ile birlikte wildcard).
- Gözlemlerden 0–100 arası **duruş skoru** ve A–F notu türetir.

## Ne yapmaz

- Form göndermez, kimlik doğrulaması denemez, dosya yüklemez, yazma metodu kullanmaz.
- Tarayıcı betiği çalıştırmaz (XSS/SQLi gibi uygulama mantığı testleri ayrı modüllerdir).
- Yanıt alınamazsa `status: unavailable` döner; başlık/skor uydurmaz.
- Skor "uyumlu/güvenli" hükmü değildir; yalnızca gözlenen başlık/TLS/CORS durumunun göstergesidir.

## Yetki kapısı

`/api/osint/web-posture` ucu `AuthzScope` ile `scan` eylemini doğrular:

- `127.0.0.1`, `::1`, `localhost` ve bu makinenin IP'leri: yerel hedef, onay gerekmez.
- Yerel özel ağdaki IP'ler: okunur tarama için otomatik izinli.
- Diğer hedefler: `config/authorized_scope.json` içinde tanımlı olmalı **ve** `consent:true` + `authorized:true` gönderilmelidir.
- Kapsam dışı hedef `target_out_of_scope` ile fail-closed reddedilir.

Her çalıştırma `log/authorized_actions.jsonl` denetim kaydına yazılır.

## API

```http
POST /api/osint/web-posture
Content-Type: application/json

{ "target": "https://ornek.com", "path": "/", "port": 443, "consent": true, "timeout": 8 }
```

Yanıt (başarılı):

```json
{
  "status": "completed",
  "simulated": false,
  "target": "ornek.com",
  "url": "https://ornek.com/",
  "final_url": "https://ornek.com/",
  "http_status": 200,
  "scheme": "https",
  "port": 443,
  "headers": { "present": { "...": "..." }, "missing": [ { "name": "content-security-policy", "severity": "medium" } ] },
  "cookies": [ { "name": "sid", "secure": true, "httponly": true, "samesite": "Lax" } ],
  "cors": { "allow_origin": "*", "wildcard": true, "wildcard_with_credentials": false },
  "methods": { "verified": true, "allowed": ["GET", "OPTIONS"], "trace_enabled": false },
  "tls": { "enabled": true, "version": "TLSv1.3", "verification": { "verified": true }, "protocols": { "TLSv1.3": { "supported": true } } },
  "observations": [ { "id": "missing_content_security_policy", "severity": "medium", "fact": "CSP başlığı yok.", "verified": true } ],
  "summary": { "score": 82, "grade": "B", "high": 0, "medium": 1, "low": 1, "info": 1 }
}
```

Başarısız/erişilemeyen hedef:

```json
{ "status": "unavailable", "simulated": false, "reason": "Errno::ECONNREFUSED: ...", "note": "HTTP yanıtı alınamadı; başlık/skor üretilmedi." }
```

## Rapor akışı

Denetim sonucu `STATE[:evidence]['webposture']` altına kaydedilir. Rapor **yeniden denetim çalıştırmaz**; yalnızca bu kaydı `webposture` bölümünde biçimlendirir. Bölüm yalnızca gerçek veri varsa otomatik seçilir (`Veri Olanlar` şablonu). `Sadece Web` şablonu `webposture` bölümünü içerir.

## Arayüz

**OSINT** sekmesi → **Web Duruşu (Posture) Denetimi** paneli. Hedef `https://ornek.com` veya `127.0.0.1:4599` olarak girilir. Üçüncü taraf hedef için "yetkim var" onay kutusu işaretlenir.
