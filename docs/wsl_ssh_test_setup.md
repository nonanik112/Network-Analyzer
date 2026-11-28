# Yerel SSH Test Sunucusu (WSL) — Kurulum Talimatları

> **Amaç:** Credentialed Patch Audit motorunun gerçek SSH bağlantısını, kendi
> kontrolümüz altındaki bir hedefte doğrulamak.
>
> **Kapsam:** Salt-okunur envanter okuma (OS sürümü, kurulu paketler / hotfix'ler).
> Exploit, brute-force, yazma işlemi, privilege escalation veya servis değiştirme **yoktur**.
>
> **Durum:** Bu dosya yalnızca talimattır. WSL kurulumu / onarımı operatör
> tarafından yapılır; uygulama kodu WSL'e müdahale etmez.

---

## 0. Mevcut durum (tespit)

`wsl --list --quiet` çıktısında `Ubuntu` görünüyor ancak distro açılamıyor:

```
D:\UbuntuDosyalari\ext4.vhdx diskini WSL2'ye eklenemedi:
System belirtilen yolunu bulamıyor.
Hata kodu: Wsl/Service/CreateInstance/MountDisk/HCS/ERROR_PATH_NOT_FOUND
```

Yani kayıt var, VHD yolu geçersiz. Aşağıdaki adımlar bunu sıfırlar.

---

## 1. Bozuk Ubuntu distrosunu temizleme (yönetici PowerShell)

```powershell
wsl --shutdown
wsl --unregister Ubuntu
```

> **UYARI:** `--unregister` o distro içindeki tüm veriyi siler.
> İçinde saklamak istediğin bir şey varsa önce yedekle:
>
> ```powershell
> wsl --export Ubuntu C:\Users\MSI\Desktop\ubuntu-backup.tar
> ```

---

## 2. Ubuntu'yu yeniden kurma

```powershell
wsl --install -d Ubuntu
```

Kurulum sonrası ilk açılışta UNIX kullanıcı adı ve şifre belirle:

```powershell
wsl -d Ubuntu
```

---

## 3. SSH sunucusunu kurma ve başlatma (WSL içinde)

```bash
sudo apt update
sudo apt install -y openssh-server
sudo mkdir -p /var/run/sshd
sudo ssh-keygen -A
```

Şifreli girişi etkinleştir (yalnızca yerel test için):

```bash
sudo sed -i 's/^#*PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
sudo sed -i 's/^#*PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config
sudo service ssh start
sudo service ssh status
```

Doğrulama:

```bash
ss -tlnp | grep ':22'
```

---

## 4. WSL IP adresini bulma

Windows PowerShell tarafında:

```powershell
wsl -d Ubuntu -- hostname -I
```

Çıktı örnek: `172.29.12.44`

> WSL2 IP'si yeniden başlatmadan değişebilir. Testten önce tekrar oku.

---

## 5. Uygulamada yetki + profil oluşturma (tarayıcı)

1. `http://localhost:4569` → **🔑 Yetki/Kimlik** sekmesi
2. **Yetkili Hedefler** alanına WSL IP'sini ekle (örn. `172.29.12.44`)
   - `credentialed` eyleminin işaretli olduğundan emin ol → **Kaydet**
3. **Kimlik Bilgisi Profilleri** alanında:
   - Profil Adı: `wsl-local`
   - Platform: `linux`
   - Kullanıcı Adı: WSL kullanıcın
   - Şifre: WSL şifren
   - Port: `22`
   - Host key doğrulaması: işaretli (ilk bağlantıda host key kabul edilmelidir)
   - **💾 Profili Kaydet**
4. Şifre/anahtar yalnızca yerel `config/credential_vault.json` dosyasına yazılır;
   API ve tarayıcı bu değerleri **görmez**.

---

## 6. Canlı testi çalıştırma

**⚡ Canlı SSH Testi** panelinde:

- Yetkili Hedef: WSL IP
- Profil: `wsl-local`
- **▶ Canlı SSH Envanter Testi**

Beklenen çıktı:
- `transport` → SSH sunucu sürümü (gerçek banner)
- `os_info` → `/etc/os-release` + `uname -a` çıktısı
- `inventory` → `dpkg-query` veya `rpm -qa` çıktısı
- `patch_feed` → `unknown` (feed yoksa) — **eksik yama iddiası üretilmez**
- `findings: []`, `simulated: false`

---

## 7. Patch feed ile gerçek bulgu testi (opsiyonel)

`config/patch_feed.json` örneği:

```json
{
  "updated_at": "2026-11-28T00:00:00+03:00",
  "packages": {
    "openssl": { "fixed_version": "3.0.14", "severity": "high" }
  },
  "hotfixes": {}
}
```

WSL'de kurulu sürüm `3.0.12` ise gerçek bir `credentialed_package_openssl` bulgusu üretilir.
Bu dosya `.gitignore` ile depo dışındadır.

---

## 8. Çalışma Notları / Talimatlar

> Bu bölüm operatör tarafından doldurulmak içindir. Yapılan adımlar,
> karşılaşılan hatalar ve çözümler buraya eklenir.

### 8.1 Uygulanan adımlar

_(henüz doldurulmadı)_

### 8.2 Karşılaşılan hatalar ve çözümler

_(henüz doldurulmadı)_

### 8.3 Test sonuçları / kanıtlar

_(henüz doldurulmadı)_

### 8.4 Notlar

_(henüz doldurulmadı)_

---

## 9. Güvenlik notları

- SSH sunucusu yalnızca yerel/WSL arayüzünde çalışır; router port forwarding **yapılmaz**.
- Kasa dosyası depoya alınmaz; dosya izinleri mümkün olduğunca kısıtlanır.
- Denetim kayıtları `log/authorized_actions.jsonl` dosyasına yazılır.
- Bu talimatlar bir saldırı senaryosu değil, salt-okunur doğrulama içindir.
