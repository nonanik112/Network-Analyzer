# DNS / E-posta Hijyeni

Amaç: Bir domain'in **gerçek DNS kayıtlarından** e-posta kimlik doğrulama ve DNS hijyeni durumunu çıkarmak. Yalnızca okunur sorgular yapılır.

## Toplanan gerçek veriler

| Alan | Kaynak | Not |
|---|---|---|
| SPF | TXT (`v=spf1`) | Kayıt sayısı, `all` niteliği, mekanizmalar, DNS lookup sayısı |
| DMARC | `_dmarc` TXT | `p`, `sp`, `pct`, `rua`, `adkim/aspf` |
| DKIM | `<selector>._domainkey` TXT | Yaygın selector'lar (`default`, `google`, `selector1/2`, `k1`, `mail`, `s1/s2`, `dkim`) |
| MX | MX + A/AAAA | Öncelik ve host çözümlenebilirliği |
| NS | NS | Sayı / yedeklilik |
| DNSSEC | DNSKEY + AD biti | AD=false tek başına imzasız kanıtı değildir |
| CAA | CAA | Sertifika otoritesi kısıtı |
| MTA-STS | `_mta-sts` TXT + `https://mta-sts.<domain>/.well-known/mta-sts.txt` | `mode`, `max_age`, `mx` |
| TLS-RPT | `_smtp._tls` TXT | Raporlama kaydı |
| BIMI | `default._bimi` TXT | Marka göstergesi |
| Wildcard | Rastgele alt alan adı A sorgusu | Wildcard DNS göstergesi |

Tüm sorgular `https://cloudflare-dns.com/dns-query` üzerinden DoH ile yapılır. Zone transferi, kayıt yazma, SMTP oturumu veya e-posta gönderme yoktur.

## Gözlemler ve skor

Her eksik/riskli durum `{id, severity, fact, verified:true}` olarak listelenir. Skor 100'den başlar; `high -18`, `medium -10`, `low -5`, `info -0` düşürülür ve A–F notuna çevrilir. Skor **hijyen göstergesidir**, "uyumlu/güvenli" kararı değildir.

Örnek gözlemler: `spf_missing`, `spf_multiple`, `spf_allow_all`, `spf_lookup_limit`, `dmarc_missing`, `dmarc_policy_none`, `dmarc_partial`, `dkim_common_selectors_missing`, `mx_unresolvable`, `ns_single`, `dnssec_no_dnskey`, `caa_missing`, `mta_sts_policy_unavailable`, `mta_sts_mode_none`, `wildcard_dns`.

## Yetki kapısı

`POST /api/osint/dns-hygiene`:

- Hedef `AuthzScope` içinde `scan` eylemiyle yetkiliyse çalışır.
- Değilse `consent:true` **ve** `authorized:true` gerekir.
- Aksi halde `consent_required` ile fail-closed reddedilir.
- Her çalıştırma `log/authorized_actions.jsonl` denetim kaydına yazılır.

## API

```http
POST /api/osint/dns-hygiene
Content-Type: application/json

{ "domain": "ornek.com", "timeout": 6, "consent": true, "authorized": true }
```

Yanıt (özet):

```json
{
  "status": "completed",
  "simulated": false,
  "domain": "ornek.com",
  "checks": {
    "spf": { "records": ["v=spf1 include:_spf.example.com ~all"], "count": 1, "all_qualifier": "~all", "dns_lookup_mechanisms": 1 },
    "dmarc": { "raw": "v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@ornek.com", "tags": { "p": "quarantine", "pct": "100" } },
    "dkim": { "selectors_found": ["selector1"], "records": { "selector1": "v=DKIM1; k=rsa; p=..." } },
    "mx": { "records": [ { "priority": 10, "host": "mail.ornek.com" } ], "health": [ { "host": "mail.ornek.com", "resolvable": true } ] },
    "ns": { "count": 2 },
    "caa": { "present": true },
    "dnssec": { "dnskey_records": 2, "ad_flag_a": true },
    "mta_sts": { "dns_record": "v=STSv1; id=...", "policy": { "status": "completed", "mode": "enforce", "max_age": 604800 } }
  },
  "observations": [ { "id": "spf_soft_fail", "severity": "low", "fact": "SPF ~all (yumuşak hata).", "verified": true } ],
  "summary": { "score": 90, "grade": "A", "high": 0, "medium": 0, "low": 2, "info": 1 }
}
```

Erişilemeyen domain: `{ "status": "error", "reason": "...", "simulated": false }` — gözlem üretilmez.

## Rapor akışı

Sonuç `STATE[:evidence]['dns_hygiene']` altına kaydedilir. Rapor **yeniden DNS sorgusu yapmaz**; yalnızca bu kaydı `dns_hygiene` bölümünde biçimlendirir. `Sadece Web` ve `Veri / Sızıntı` şablonlarında yer alır; `Veri Olanlar` varsayılanı gerçek kayıt varsa otomatik seçer.

## Arayüz

**OSINT** sekmesi → **DNS / E-posta Hijyeni** paneli. Domain girilir; kapsam dışı domain için "yetkim var" onay kutusu işaretlenir.
