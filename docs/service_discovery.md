# Yerel Servis Keşfi (mDNS / SSDP / SNMP / SMB)

Amaç: Yerel ağdaki servisleri **gerçek protokol konuşmalarıyla** keşfetmek. Hiçbir
kimlik doğrulama denemesi, yazma işlemi veya yapılandırma değişikliği yapılmaz.
Yanıt alınamazsa `no_response` / `closed` / `timeout` döner; sahte cihaz veya
servis kaydı üretilmez.

## Kontroller

| Kontrol | Protokol | Ne yapar | Üretilen gerçek veri |
|---|---|---|---|
| `mdns` | UDP 5353, `224.0.0.251` | Önce `_services._dns-sd._udp.local` PTR, sonra bulunan servis türleri için PTR/SRV/TXT/A/AAAA | Servis türü, örnek adı, host, port, adresler, TXT |
| `ssdp` | UDP 1900, `239.255.255.250` | `M-SEARCH` (`ssdp:all`), ardından cihaz açıklama XML'i (yalnızca özel/loopback/link-local adres) | `LOCATION`, `ST`, `USN`, `SERVER`, friendlyName, manufacturer, modelName, deviceType |
| `snmp` | UDP 161 | v2c GET: `sysDescr`, `sysObjectID`, `sysUpTime`, `sysContact`, `sysName`, `sysLocation` | sys* değerleri; topluluk modu `default_public` / `custom` (değer asla yazdırılmaz) |
| `smb` | TCP 445 | SMB2 `NEGOTIATE` (2.0.2, 2.1, 3.0, 3.0.2, 3.1.1) | Dialect, security mode, imzalama etkin/zorunlu, server GUID, capabilities |

## Gözlemler

Her gözlem `{id, severity, verified:true, fact}` olarak listelenir:

- `smb_signing_disabled` (high) — SMB imzalama kapalı.
- `smb_signing_not_required` (medium) — imzalama etkin ama zorunlu değil.
- `smb_legacy_dialect` (low) — SMB 2.0.2 / 2.1.
- `snmp_default_community` (high) — varsayılan `public` topluluğu yanıt verdi.
- `snmp_community_based` (medium) — SNMPv1/v2c topluluk tabanlı erişim; SNMPv3/USM test edilmedi.
- `upnp_igd_exposed` (medium) — SSDP'de InternetGatewayDevice tanıtımı.
- `upnp_description_exposed` (info) — UPnP cihaz açıklaması görünür.
- `mdns_services_advertised` (info) — mDNS servis yayını.

Bunlar **gözlem**dir; "zafiyet kesin" veya "uyumlu" hükmü değildir.

## Yetki ve güvenlik

- Hedef boşsa yalnızca `mdns` + `ssdp` (bağlantı yerel multicast) çalışır.
- Hedef verilmişse `AuthzScope.authorized?(target, 'scan')` kontrol edilir; kapsam
  dışıysa `consent:true` + `authorized:true` gerekir, aksi halde `consent_required` ile reddedilir.
- SNMP/SMB hedefi olmadan çalışmaz (`target_required`).
- UPnP açıklama XML'i yalnızca aynı host veya özel/loopback/link-local adresten
  çekilir (SSRF ve dış hedefe çıkış engeli).
- Her hedefli çalıştırma `log/authorized_actions.jsonl` denetim kaydına yazılır.
- Özel topluluk adı yanıtta gösterilmez; yalnızca `custom` bilgisi raporlanır.

## API

```http
GET /api/discovery/status
```

```http
POST /api/discovery/services
Content-Type: application/json

{
  "target": "192.168.1.1",
  "checks": ["mdns", "ssdp", "snmp", "smb"],
  "timeout": 3,
  "community": "public",
  "consent": true
}
```

Yanıt (özet):

```json
{
  "status": "completed",
  "simulated": false,
  "target": "192.168.1.1",
  "checks": ["mdns", "ssdp", "snmp", "smb"],
  "mdns": { "status": "completed", "services": [] },
  "ssdp": { "status": "completed", "devices": [] },
  "snmp": { "status": "completed", "community_mode": "default_public", "values": { "sys_name": "gw" } },
  "smb": { "status": "completed", "dialect": "3.1.1", "signing_enabled": true, "signing_required": true },
  "observations": [],
  "summary": { "high": 0, "medium": 0, "low": 0, "info": 0 }
}
```

## Rapor akışı

Sonuç `STATE[:evidence]['services']` altına kaydedilir. Rapor **yeniden sorgu
yapmaz**; yalnızca bu kaydı `services` bölümünde biçimlendirir. `Ağ Keşfi` ve
`Sızma Testi` şablonlarında yer alır; `Veri Olanlar` varsayılanı gerçek kayıt
varsa otomatik seçer.

## Arayüz

**Network** sekmesi → **Servis Keşfi** paneli. Hedef IP, SNMP community (boş =
public), zaman aşımı ve kontrol kutuları. Kapsam dışı hedef için "yetkim var"
onayı işaretlenir.
