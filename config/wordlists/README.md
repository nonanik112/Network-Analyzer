# Yerel Hash Sözlükleri

`Hash Cracking` sekmesi yalnızca bu dizindeki `*.txt` dosyalarını okur.
Her satır bir aday paroladır (boş satırlar yok sayılır).

- Dış servis, API veya rainbow table indirmesi yapılmaz.
- Dosya adı `File.basename` ile sınırlandırılır; dizin dışına çıkılamaz.
- Varsayılan olarak gömülü yaygın parola listesi de kullanılır.
- Kendi sözlüğünüzü buraya kopyalayıp arayüzde seçebilirsiniz.

Desteklenen algoritmalar: MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512.
bcrypt/argon2/crypt formatları desteklenmez (`unsupported` döner).
