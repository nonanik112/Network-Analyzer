# Keşif+ / Gizli Motorlar (`discovery_plus.js`)

Bu panel, daha önce yalnızca API üzerinden erişilebilen gerçek yetenekleri tek
yerde toplar. Hiçbir sonuç sabit, örnek veya simüle değildir.

## Paneller

| Panel | API | Gerçek kaynak |
|---|---|---|
| DNS Numaralandırma | `POST /api/dns/enum` | Sistem DNS çözücüsü; A/MX/NS/TXT kayıtları |
| Güvenlik Duvarı Parmak İzi | `POST /api/analyze/firewall` | ICMP TTL + 22/80/443/3389/8080 TCP durumu |
| Trafik Analizi | `GET /api/traffic/analyze` | Oturumdaki gerçek paket/cihaz sayaçları |
| Bilinmeyen Cihazlar | `GET /api/devices/unknown` | `STATE[:hosts]` içindeki kimliksiz cihazlar |
| Güvenlik Skoru | `POST /api/security/score` | Mevcut cihaz/port/zafiyet/DNS/HTTP verisi |
| Yerel Bağlantı | `GET /api/connection/status` | Arayüz, ağ geçidi, ağ, uptime |
| Bulut / Container | `GET /api/cloud/discover` | Yerel metadata uçları + K8s/Docker soket varlığı |

## Yetki ve fail-closed

- `POST /api/dns/enum`: `AuthzScope.authorized?(domain, 'scan')`. Kapsam dışı
  domain `target_out_of_scope` döner; sorgu yapılmaz.
- `POST /api/analyze/firewall`: `AuthzScope.authorized?(target, 'vuln')`.
  Hedef verilmezse yalnızca yerel ağ geçidi kullanılır; sabit public DNS
  hedefi yoktur.
- `GET /api/network/ips`: yalnızca oturumda gerçekten keşfedilen adresleri
  döndürür. Sabit `8.8.8.8` / `1.1.1.1` gibi enjeksiyonlar kaldırılmıştır.
- Geçersiz domain/hedef `invalid_domain` / `invalid_target` ile reddedilir.
- `POST /api/connection/external` artık sabit public DNS hedeflerini yoklamaz;
  yalnızca yerel ağ geçidini ve kapsam dosyasındaki yetkili hedefleri test eder.
  Yetkili hedef yoksa `no_authorized_target` döner.
- `POST /api/security/threat-check` hedefi `AuthzScope` (`vuln`) ile doğrulanır;
  kapsam dışı hedef `target_out_of_scope` döner ve harici kaynak sorgulanmaz.

## Rapor

- DNS sonuçları `STATE[:evidence]['dns_enum']` altına yazılır ve **DNS
  Numaralandırma (A/MX/NS/TXT)** bölümüne girer.
- Firewall sonuçları `STATE[:evidence]['firewall']` altına yazılır ve
  **Güvenlik Duvarı Parmak İzi** bölümüne girer.
- Risk analizi `POST /api/risk/analyze` → `STATE[:evidence]['risk']` →
  **Risk Skoru & Kontroller**.
- MITRE eşlemesi `POST /api/mitre/map` → `STATE[:evidence]['mitre']` →
  **MITRE ATT&CK Eşlemesi** (feed yoksa kayıt yazılmaz).
- Bulut tespiti yalnızca gerçekten gözlenirse `STATE[:evidence]['cloud']` →
  **Bulut / Container Ortamı**.
- Rapor üretimi sorguları yeniden çalıştırmaz; yalnızca kayıtlı veriyi okur.

## Test

```bash
# Kapsam dışı domain fail-closed
curl -s -X POST http://127.0.0.1:4599/api/dns/enum \
  -H 'Content-Type: application/json' -d '{"domain":"example.com"}'

# Yerel hedefte firewall parmak izi
curl -s -X POST http://127.0.0.1:4599/api/analyze/firewall \
  -H 'Content-Type: application/json' -d '{"target":"127.0.0.1"}'
```
