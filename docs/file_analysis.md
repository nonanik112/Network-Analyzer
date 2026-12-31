# Dosya Analizi (`file_analyzer.rb`)

Yerel, salt okunur dosya inceleme motoru. Dosya çalıştırmaz, dosya yazmaz;
isteğe bağlı hash itibarı (`online: true`) dışında ağa çıkmaz ve o durumda da
yalnızca SHA256 değeri sorgulanır, dosya içeriği gönderilmez. Tüm çıktı gerçek
dosya içeriğinden türetilir; veri yoksa alan `unavailable`/`unknown` kalır ve
sahte eşleşme üretilmez.

## API

```
GET  /api/file/status
POST /api/file/analyze
```

`POST /api/file/analyze` gövdesi:

```json
{
  "paths": ["C:/Users/MSI/Downloads/sample.exe"],
  "yara_rules": "C:/rules/malware.yar",
  "include_strings": true,
  "query_reputation": true,
  "online": true
}
```

- `paths` zorunludur; en fazla `FileAnalyzer::MAX_FILES` (20) dosya işlenir.
- `yara_rules` bir dosya veya klasör olabilir; boşsa `config/yara_rules`
  altındaki gerçek kurallar kullanılır.
- `include_strings` yalnızca string/URL/IP/e-posta/anahtar sözcük çıkarımını
  açar; kapatmak hash ve biçim analizini etkilemez.
- `query_reputation` SHA256 için `MalwareIocScanner.query_indicator` sorgusunu
  açar; `online` yalnızca hash değerinin abuse.ch MalwareBazaar
  `query=get_info` ile sorulup sorulmayacağını belirler. Dosya içeriği asla
  gönderilmez/saklanmaz; eşleşme yoksa `confidence: unknown` döner.
- Yerel `AuthzScope` kapısı ve `audit_action` çağrısı korunur.

## Üretilen alanlar

| Alan | Açıklama |
|---|---|
| `hashes` | SHA256, SHA1, MD5 |
| `type` | Magic imza veya metin/ikili sınıflandırması |
| `entropy` | Örnek üzerinde Shannon entropisi (0–8) |
| `pe` | PE32/PE32+, machine, bölümler, bölüm entropisi, import DLL/fonksiyonları, RWX, sertifika tablosu, derleme zamanı |
| `elf` | ELF sınıfı, endian, tür, machine, entry point, bölüm entropisi, `.dynsym`/`.dynamic` importları |
| `image` | PNG/JPEG/GIF metadata, EXIF alanları (çekim cihazı/tarih/GPS özeti) |
| `trailing_data` | EOF işaretinden (PNG `IEND`, JPEG `EOI`, ZIP `EOCD`) sonra kalan bayt/offset/hash özeti |
| `pdf` | Etkin belirteçler (`/JavaScript`, `/JS`, `/OpenAction`, `/Launch`, `/EmbeddedFile`, `/RichMedia`) |
| `ole` | Office makro göstergeleri |
| `zip` | Girdi sayısı/listesi ve riskli uzantılar (`.exe`, `.dll`, `.ps1`, `.js`, `.vbs`, ...) |
| `strings` | Sayı, örnek, URL, IPv4, e-posta, script anahtar sözcükleri ve `registry_keys` |
| `ioc_candidates` | URL/IP/registry gibi stringlerden türetilen aday göstergeler (içerik saklanmaz) |
| `reputation` / `ioc_feed` | Aynı `query_indicator` sonucu ve yerel IOC beslemesi eşleşmesi; eşleşme yoksa `unknown` |
| `yara` | `completed` / `unavailable` / `error`; eşleşmeler yalnızca gerçek YARA çıktısından |

## Sınırlar ve fail-closed davranış

- Dosya başına `MAX_FILE_BYTES` (32 MB), toplam `MAX_TOTAL_BYTES` (128 MB),
  örnekleme `SAMPLE_BYTES` (8 MB).
- Normal dosya değilse `not_regular_file`, okunamıyorsa `not_readable`,
  yoksa `not_found`, boşsa `empty_file`.
- YARA binary'si yoksa `unavailable` / `yara_binary_not_found`.
- Kural yoksa `unavailable` / `rules_not_provided`.
- YARA 30 sn içinde bitmezse `timeout`.
- YARA çıkış kodu 2 ise `error` / `yara_error`; eşleşme uydurulmaz.

## Gözlemler

`observations` yalnızca gerçek içerikten doğrulanabilir olgular üretir:

- IOC beslemesinde SHA256 eşleşmesi (`high`)
- Yüksek entropi + büyük dosya (`medium`)
- Script/komut anahtar sözcükleri (`medium`)
- PDF JavaScript / diğer etkin belirteçler (`medium` / `low`)
- Office makro göstergeleri (`medium`)
- Arşiv içinde yürütülebilir/script girdileri (`medium`)
- İmzasız görünen PE, RWX bölümü, geçersiz zaman damgası (`low` / `medium`)
- Gerçek YARA eşleşmesi (`high`)

## Rapor

Sonuçlar `STATE[:evidence]['files']` altında saklanır ve `files` rapor
bölümüne girer. Rapor üretimi analizi yeniden çalıştırmaz. Bölüm yalnızca
gerçek bir analiz kaydı varsa "Veri Olanlar" seçiminde görünür.

## Arayüz

**Malware / IOC** sekmesindeki **Dosya Analizi** paneli:

- Satır başına bir dosya yolu
- İsteğe bağlı YARA kural dosyası/klasörü
- String/URL/IP/registry çıkarımı, IOC itibarı ve çevrimiçi (yalnız hash) seçenekleri
- `🔎 Analiz Et` ve `⚙ Durum` düğmeleri

## Test

```bash
ruby -Ilib -e "require 'network_analyzer/file_analyzer'; \
  p NetworkAnalyzer::FileAnalyzer.analyze(paths: ['C:/Windows/System32/notepad.exe'])[:summary]"
```

YARA testi için `yara` binary'si ve gerçek bir kural dosyası gerekir;
aksi halde beklenen sonuç `yara.status == "unavailable"` olur.
