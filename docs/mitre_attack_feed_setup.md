# MITRE ATT&CK Eşleme — resmi feed kurulumu

Bu modül **yalnızca resmi MITRE ATT&CK STIX verisi** ile çalışır. Feed yoksa `status:unavailable` döner; örnek/uydurma technique ID veya TTP **üretilmez**.

## 1) Feed'i indir

MITRE'in resmi ATT&CK STIX data deposundan enterprise-attack paketini al:

```
https://github.com/mitre-attack/attack-stix-data/raw/master/enterprise-attack/enterprise-attack.json
```

PowerShell örneği:

```powershell
Invoke-WebRequest `
  -Uri 'https://github.com/mitre-attack/attack-stix-data/raw/master/enterprise-attack/enterprise-attack.json' `
  -OutFile 'config/mitre_attack.json'
```

Dosya boyutu birkaç MB olabilir. Depoya girmemesi için `.gitignore` içinde `config/mitre_attack.json` zaten var.

Alternatif: ortam değişkeni ile farklı yol kullan:

```powershell
$env:NETANALYZER_MITRE_FEED = 'C:\path\enterprise-attack.json'
```

## 2) Sunucuyu restart et

Feed başlangıçta indekslenir. Dosyayı koyduktan sonra dashboard'u yeniden başlat.

## 3) Doğrula

```powershell
curl http://localhost:4569/api/mitre/status
```

Beklenen (feed yüklüyse):

```json
{
  "available": true,
  "technique_count": 600,
  "loaded_from": ".../config/mitre_attack.json",
  "error": null
}
```

Feed yoksa:

```json
{
  "available": false,
  "error": "feed_file_missing",
  "note": "MITRE ATT&CK STIX feed'i yüklenemedi ... örnek TTP üretilmez."
}
```

## 4) Eşleme nasıl yapılır?

`lib/network_analyzer/mitre_engine.rb` içindeki `MODULE_TECHNIQUES` tablosu açıkça tanımlıdır:

| Modül | Technique |
|---|---|
| `port_scan`, `deep_probe` | `T1595` Active Scanning |
| `vuln_scan`, `web_app_test` | `T1595.002` Vulnerability Scanning |
| `exploit_verified` | `T1190` Exploit Public-Facing Application |

Bu ID'ler feed'de **varlığı doğrulanmadan sonuca yazılmaz**. Feed'de olmayan ID `unresolved_mapping_ids` içinde raporlanır.

Savunma/okuma modülleri (honeypot, cloud, DHCP, credentialed audit, anomaly/ML) **kasıtlı olarak eşlenmez**; onları saldırı tekniği olarak etiketlemek yanlış olur.

## 5) API

- `GET /api/mitre/status` — feed durumu
- `POST /api/mitre/map` — gerçek bulguları eşler; isteğe bağlı `{"findings":[...]}` gönderilmezse `STATE[:vulnerabilities]` ve keşfedilen host portları kullanılır

Arayüz: Security → **🎯 MITRE ATT&CK Eşleme → 🎯 Eşle**.

## 6)Fail-closed davranış

- Feed yoksa → `status:unavailable`, `techniques:[]`
- Hiç gerçek bulgu yoksa → `status:completed`, `techniques:[]`, `coverage_ratio:0`
- `control_validation` her zaman `not_evaluated` döner; gerçek telemetri olmadan "kontrol çalışıyor" denmez
- Hiçbir sonuç `simulated:true` üretmez
