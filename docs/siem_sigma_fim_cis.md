# SIEM Log Collection + Sigma Validation + FIM + CIS-aligned Local Audit

Amaç: yerel makinede **gerçek** logları toplamak, **gerçek** Sigma kural dosyalarını doğrulayıp eşleştirmek, dosya bütünlüğünü gerçek SHA256 baseline ile kontrol etmek ve yerel hardening gözlemlerini bir politika ile karşılaştırmak. Uzak host kabul edilmez; olay, bulgu veya uyum hükmü uydurulmaz.

## Fail-closed davranış

| Durum | Sonuç |
|---|---|
| Windows Event Log okunamıyor (ör. izin yok) | `status:"unavailable"`, `reason:"windows_event_log_unavailable"` |
| `/var/log/...` veya `journalctl` yok | `status:"unavailable"` / `error` |
| Sigma kural dosyası yok | `status:"unavailable"`, `reason:"sigma_rules_missing"` |
| Geçerli Sigma kuralı yok | `status:"unavailable"`, `reason:"no_valid_sigma_rules"` |
| FIM baseline yok | `check` → `status:"not_evaluated"`, `reason:"baseline_missing"` |
| CIS politika dosyası yok | `compliance_verdict:"not_issued"` |

`matched_count: 0` yalnızca **gerçek olaylar okunduğu için** anlamlıdır; kaynak okunamadıysa 0 döndürülmez.

## Log kaynakları

- Windows: `wevtutil qe <channel> /f:text /c:N /rd:true` — salt okunur. İzin verilen kanallar: `Security`, `System`, `Application`, `PowerShell/Operational`. `Security` okunamazsa gerçek `System` kanalına düşülür ve `channel` yanıtta belirtilir.
  - Çıktı **Windows-1254 / ISO-8859-9** olarak çözülür; CP857/CP850 yalnızca tanımsız bayt varsa düşülecek kod sayfalarıdır. `wevtutil` satır sonlarındaki NUL baytları temizlenir. Böylece `Başarısı`, `özel`, `Kimlik Bilgileri` metinleri bozulmaz.
  - Olaylar `Event[n]:` işaretine göre ayrıştırılır (`parsing:"event_blocks"`). Boş satır ayıracı yalnızca işaret yoksa fallback olarak kullanılır; açıklama paragrafları `event_id:null` sahte olayları olarak sayılmaz.
- Linux/macOS: `tail -n N /var/log/auth.log|syslog|secure` veya `journalctl -n N`.
- Uygulama: `log/authorized_actions.jsonl` (gerçek audit kayıtları).
- `query` yalnızca metin filtresidir; komut veya XPath enjekte edilmez.

Olay kimliği `source|channel|event_id|timestamp|message` SHA1’idir; içerik tekrarı aynı ID’yi üretir. `collected` gerçek olay sayısıdır; parçalanmış açıklama satırları değildir.

## Sigma

Kurallar `config/sigma_rules/*.yml` içinde gerçek YAML dosyalarıdır. Desteklenen alan eşleştirme:

- eşitlik (varsayılan), `|contains`, `|startswith`, `|endswith`, `|re` (regex), `*` wildcard
- koşullar: `selection`, `and`, `or`, `not`, parantez, `1 of selection*`, `all of selection*`

Koşul ayrıştırıcısı **kendi recursive-descent parser**’dır; `eval`/arbitrary code çalıştırılmaz. `POST /api/siem/sigma/validate` yalnızca kural şemasını doğrular; tespit iddia etmez.

İçe gelen 10 gerçek kural dosyası (Windows 4625 / 4648 / 4663 / 4720 / 7045, Linux `failed password`
ve IdP denetim günlükleri için `identity_*` kuralları) tespit **mantığıdır**; hiçbir olay üretmez.
`identity_*` kuralları `product: identity` / `service: idp_audit` bekler; yerel Windows/Linux toplama
kaynağından doğrudan eşleşmez, IdP günlüğü gerçek olarak aktarıldığında çalışır. Her kural
`POST /api/siem/sigma/validate` ve `SiemEngine.validate_rule` ile doğrulanır; sentetik tatbikat
senaryoları `AttackDrill` MITRE eşlemesinde bu kural adlarına referans verir.

## FIM

- `POST /api/siem/fim/baseline` — mutlak, mevcut dosya yollarının SHA256 + boyut + mtime + mod kaydını `config/fim_baseline.json` dosyasına yazar.
- `POST /api/siem/fim/check` — aynı yolların gerçek durumunu baseline ile karşılaştırır: `unchanged`, `modified`, `deleted`, `not_in_baseline`.
- Dosya içeriği hiçbir zaman API/WS ile döndürülmez.
- Dizinler, göreli yollar ve var olmayan yollar reddedilir.
- Arayüzde alan boşsa `GET /api/siem/fim/status` ile **gerçek baseline yolları** okunur; JSON dizi veya tek mutlak yol (`C:\...` backslash dahil) kabul edilir. Parse/eksik yol hatası artık sessizce kaybolmaz, `fim_path_missing` / `no_valid_paths` olarak gösterilir.

## CIS-aligned yerel denetim

`POST /api/siem/cis/audit` arka planda **gerçek** `ComplianceAudit.run` kontrollerini çalıştırır (salt-okunur OS komutları). `GET /api/siem/cis/status/:task_id` sonucu döndürür.

- Bu bir **resmi CIS benchmark sonucu değildir**; yanıtta `official_cis_benchmark:false` vardır.
- `config/cis_policy.json` (gitignore) örnek biçim:

```json
{
  "profile": "auto",
  "required_pass": ["firewall_profiles", "uac", "smb_signing"]
}
```

Politika yoksa gözlemler gösterilir ama `compliance_verdict:"not_issued"` kalır. Politika varsa `pass` / `fail` / `not_issued` hesaplanır; `unknown` durumları `pass` sayılmaz.

## API

- `GET /api/siem/status`
- `POST /api/siem/logs/collect`
- `POST /api/siem/sigma/validate`
- `POST /api/siem/sigma/match`
- `GET /api/siem/fim/status`
- `POST /api/siem/fim/baseline`
- `POST /api/siem/fim/check`
- `POST /api/siem/cis/audit`
- `GET /api/siem/cis/status/:task_id`

## Arayüz

Security → **🛡️ SIEM / Sigma / FIM / CIS-aligned Local Audit**

Önerilen sıra: `ℹ️ Durum` → `📥 Log Topla` → `✅ Sigma Doğrula` → `🎯 Sigma Eşle` → FIM `📸 Baseline Al` / `🔍 Baseline Kontrol` → `🧪 Denetim Başlat` → `📊 CIS Sonucu`.

Tüm ayrıştırma, eşleştirme, hash’leme ve hüküm Ruby tarafındadır; JS yalnızca `fetch()` ve JSON gösterimi yapar.
