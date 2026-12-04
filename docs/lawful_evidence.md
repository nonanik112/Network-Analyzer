# Lawful Evidence Intake

Amaç: mahkeme kararına dayalı **resmî operatör/kurum raporunu** yerelde incelemek; eksik alanları, tarih/saat tutarlılığını ve delil zincirini görünür kılmak.

## Değişmez sınır

- **Telefon numarasından canlı konum sorgusu yoktur.** Böyle bir uç, API entegrasyon noktası veya "numara gir → konum al" akışı yoktur.
- Hiçbir operatör, kolluk veya ücretli konum servisine bağlanılmaz; **ağ isteği atılmaz**.
- Yalnızca kullanıcının yapıştırdığı rapor metni ve olay kayıtları işlenir.
- Kişi atfı, "saldırgan şudur" veya "tam adres budur" hükmü üretilmez.
- Canlı konum yalnızca **yetkili operatör/kolluk** tarafından, mahkeme kararına istinaden ve kendi altyapısından sağlanır. Bu modül o kanalın yerine geçmez.
- Çıktı hukuki görüş değildir (`legal_advice:false`).

## Uçlar

| Yöntem | Uç | Girdi | Açıklama |
|---|---|---|---|
| GET | `/api/lawful/status` | — | Yetenekler ve sınır açıklaması. Ağ isteği yapmaz. |
| POST | `/api/lawful/analyze` | `{"raw":"...","case_no":"...","court_order_no":"..."}` | Rapor metnini yerelde ayrıştırır; SHA-256, alanlar, gözlemler. |
| POST | `/api/lawful/template` | metadata | Resmî kanala başvuru için talep şablonu üretir. Sorgu göndermez. |
| POST | `/api/lawful/chain-of-custody` | `{"events":[{"at":"...","actor":"...","action":"..."}]}` | Delil zinciri sırası ve eksik alan denetimi. |

## Analiz edilen alanlar

- Vaka/soruşturma numarası, mahkeme kararı numarası/tarihi
- Yetkili kurum, operatör/hizmet sağlayıcı
- MSISDN/IMSI/IMEI (raporda varsa)
- Veri türü ve canlı/tarihsel ayrımı
- Tarih/saat damgaları, hücre/baz istasyonu alanları, koordinat ve adres alanları
- Teslim alan kişi/tutanak, hash/imza/zaman damgası

## Fail-closed / dürüstlük kuralları

- Rapor metni yoksa `reason:"report_required"`.
- Alan yoksa `observations` içinde `attention:true` olgusu; eksik alan tahminle doldurulmaz.
- Hücre ID tek başına açık adres değildir; koordinatın kaynağı ayrıca teyit edilmelidir.
- Hiçbir sonuç "konum doğrulandı" iddiası taşımaz (`location_claimed:false`).
