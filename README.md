# SDPI — Selective DPI Bypass for Discord

<p align="center">
  <img src="assets/logo.png" width="112" height="112" alt="SDPI Logo">
  <br>
  <b>Windows 11 x64 için Discord masaüstü uygulamasına özel, süreç bazlı DPI baypas çözümü.</b>
  <br>
  <sub>Geliştirici: <a href="https://github.com/SametDrs">SametDrs</a></sub>
</p>

<p align="center">
  <img src="assets/ekrangoruntusu.png" width="360" alt="SDPI arayüzü">
</p>

---

## 🎯 Neden SDPI? (Geliştirilme Amacı)

Bu projenin geliştirilmesindeki temel çıkış noktası, klasik yöntemlerin yetersiz kalması ve günlük kullanımı olumsuz etkilemesidir:

* **DNS Yetersizliği:** Windows ağ ayarlarından `1.1.1.1` (Cloudflare) veya Google DNS tanımlansa dahi ISS düzeyindeki derin paket inceleme (DPI) ve SNI blokajları aşılamamaktadır.
* **Antivirüs & Genel Araç Çakışmaları:** GoodbyeDPI gibi sistem genelindeki tüm ağ trafiğini yönlendiren araçlar, **Kaspersky** gibi gelişmiş antivirüs/güvenlik yazılımlarıyla çakışabilmekte ya da oyun ve bankacılık trafiğinde kararsızlıklara yol açabilmektedir.

**SDPI**, tüm internet bağlantısını riske atmak yerine **yalnızca Discord istemcisine ait ağ paketlerini (`PID` bazlı)** izole eder. Böylece hem Kaspersky gibi güvenlik yazılımlarıyla sorunsuz çalışır hem de sisteminizin diğer hiçbir trafiğine dokunmadan Discord'u stabil hale getirir.

---

## 🚀 Öne Çıkan Özellikler

- **Süreç Bazlı İzolasyon (Process-Bound):** Trafik filtreleme IP veya alan adına göre değil, `%LOCALAPPDATA%\Discord*` yol sınırları ve `"Discord Inc."` Authenticode dijital imzasıyla doğrulanmış Discord süreçlerine (`PID`) göre yapılır.
- **Sıfır Yan Etki (`packets_non_discord_modified == 0`):** Tarayıcılar (Chrome, Edge, Firefox), oyunlar (Steam, Riot Client) ve sistem servisleri ağ motorundan kesinlikle etkilenmez.
- **Ses ve Görüntü Dokunulmazlığı:** Sesli sohbet, kamera ve ekran paylaşımına ait UDP (RTP/DTLS) paketleri doğrudan passthrough bırakılır; paket kaybı veya gecikme yaşanmaz.
- **Canlı Gecikme (Ping) Göstergesi:** Discord kenar sunucularına olan anlık ağ gecikmesi arayüzde gerçek zamanlı olarak izlenir.
- **Tek Tıkla "Onar" (Bağlantı Onarımı):** Discord güncelleme veya ses bağlantısı döngüsünde kaldığında DNS önbelleğini temizler ve Discord ağ servisini tek tıkla yeniler.
- **Akıllı Otomatik Mod Geçişi (Auto-Fallback):** Standart modda ISP blokajı aşılamazsa kullanıcı müdahalesine gerek kalmadan alternatif uyumluluk modlarını dener.
- **Sistem Tepsisi Entegrasyonu:** Windows açılışında sessizce sağ altta başlayabilir; pencere kapatıldığında sistem tepsisinde çalışmaya devam eder.
- **Alan Adı Bazlı DNS Düzeltme:** ISS'nin zehirlediği DNS cevapları yalnızca Discord alan adları için DNS-over-HTTPS (Cloudflare/Google) ile doğru adreslerle değiştirilir; diğer tüm DNS trafiğine dokunulmaz.
- **Tek Tıkla Kurulum:** Kurulum dosyası sihirbaz sormadan kurar, kısayolları oluşturur ve uygulamayı açar.

---

## 🛠️ Hızlı Başlangıç

1. [Releases](https://github.com/SametDrs/DiscordDPI/releases) sayfasından **`SDPI_2.0.0_x64-setup.exe`** dosyasını indirin.
2. Çift tıklayın ve yönetici iznini (UAC) onaylayın. Kurulum kendiliğinden tamamlanır ve SDPI açılır.
3. Ortadaki güç düğmesine basın. Halka yeşile döndüğünde Discord trafiği yönlendiriliyordur.

Ayarlar ve günlükler `%ProgramData%\SDPI` altında tutulur. Kaldırmak için Windows "Uygulamalar" listesinden **SDPI**'yi kaldırın.

### Kaynaktan derleme

```powershell
# 1) Paket motoru (C++ / WinDivert) -> engine/sdpi-engine.exe
cmake -S core -B core/build -G "Visual Studio 17 2022" -A x64
cmake --build core/build --config Release

# 2) Masaüstü uygulaması (Tauri 2) ve kurulum dosyası
cd desktop
npm install
npm run tauri build   # -> src-tauri/target/release/bundle/nsis/SDPI_2.0.0_x64-setup.exe
```

---

## ⚙️ Gereksinimler

- **İşletim Sistemi:** Windows 10 / 11 (64-bit), WebView2 (Windows 11'de hazır gelir)
- **Derleme için:** Visual Studio 2022 Build Tools (C++), Rust (stable), Node.js 20+
- **Ağ Sürücüsü:** WinDivert 2.2.2 (resmî imzalı ikili dosyalar `engine/` ve `drivers/` dizininde hazırdır)

---

## 🔒 Güvenlik ve Mimari İlkeleri

1. **Kill-Switch Yoktur:** Motor durdurulduğunda bilgisayarınızın genel internet bağlantısı asla kesilmez.
2. **Güvenli Soket Yönetimi:** Motor kapandığında yalnızca Discord'un açık TCP oturumları ve ağ servisi sıfırlanır; diğer uygulamalar kesintisiz çalışmaya devam eder.
3. **Korumalı IPC İletişimi:** C++ paket motoru ile Tauri arayüzü arasındaki iletişim, kullanıcının benzersiz SID'ine kilitlenmiş yerel Win32 Named Pipe DACL ile korunur.

---

## 💡 Teşekkür & Referanslar (Acknowledgments)

Bu proje, açık kaynak topluluğunun değerli araştırmaları ve araçları sayesinde hayata geçirilmiştir:

* **[GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI)** (by ValdikSS) — Pasif DPI engelleme analizi ve TCP/TLS paket bölümleme teknikleri.
* **[Zapret](https://github.com/bol-van/zapret)** (by bol-van) — Gelişmiş multi-platform DPI atlatma teknikleri ve stratejileri.

---

## 📄 Lisans

Bu proje [Apache License 2.0](LICENSE) kapsamında lisanslanmıştır.  
Kullanılan harici bileşen: [WinDivert](https://reqrypt.org/windivert.html) (LGPL-3.0 / GPL-2.0).
