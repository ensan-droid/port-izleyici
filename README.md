# Port İzleyici

Windows üzerinde açık TCP/UDP portlarını, süreç bazlı anlık **Download / Upload** trafiğini, aktif dış IP bağlantılarını ve dijital imza durumlarını **`http://localhost/`** üzerinden canlı izleyen, harici bağımlılığı olmayan hafif bir Node.js aracıdır.

## Özellikler

- **Anlık Trafik İzleme (`↓ Download` / `↑ Upload`):**
  - Üst çubukta bilgisayarın toplam ağ kartı indirme/yükleme hızı (`Get-NetAdapterStatistics`).
  - Her port ve süreç için anlık okuma/yazma hızı ile oturum/süreç toplamları (`Win32_Process`).
- **Ayrıntılı Port Detay Sayfası (`/port`):**
  - Herhangi bir porta tıklandığında ayrı sayfada canlı trafik grafiği, **İçeriye Gelen** ve **Dışarıya Giden** bağlantılar, süreç yolu ve komut satırı bilgileri.
- **🌐 Dış Bağlantılar Sekmesi:**
  - Dinleme portu açmadan dışarı bağlanan süreçler dahil tüm aktif dış IP bağlantılarını listeler.
  - Her bağlantı için uzak IP'nin **sahibi/kurumu ve konumu**, **ters DNS**, **dış portun amacı** (HTTPS, STUN, RustDesk, FTP vb.) ve otomatik **güvenilirlik değerlendirmesi** (`Güvenilir`, `Dikkat`, `Şüpheli`) sunar.
- **🛡️ Windows Dijital İmza Doğrulaması:**
  - `Get-AuthenticodeSignature` ile çalıştırılabilir dosyaların ve korumalı `System32` süreçlerinin Microsoft/Windows dijital imzasını doğrular; geçerli imzalı uygulamaları güvenilir olarak işaretler.
- **Güvenlik & Yerel Çalışma:**
  - Yalnızca `127.0.0.1` (localhost) üzerinde dinler; ağa açık değildir.
  - Gerekli durumlarda arayüz üzerinden süreç kapatma (`✕ Kapat`) desteği sunar.

## Dosya Yapısı

- `server.js` — Node.js HTTP sunucusu, PowerShell/CIM veri toplama, IP istihbaratı ve imza doğrulama API'si (`/api/ports`, `/api/port`, `/api/external`, `/api/kill`)
- `index.html` — Sekmeli ana arayüz (Web arayüzü olanlar, Dış Bağlantılar, Geliştirme, Veritabanı, Windows/Sistem, UDP, Tümü)
- `port.html` — Tekil port detay sayfası ve canlı SVG trafik grafiği
- `Başlat.bat` — Sunucuyu başlatır ve tarayıcıda `http://localhost/` adresini açar
- `Gizli Başlat.vbs` — Sunucuyu arka planda penceresiz başlatır

## Çalıştırma

Node.js kurulu olmalıdır (ek `npm install` gerekmez):

```powershell
node server.js
```

Ardından tarayıcıda **`http://localhost/`** adresini açın. (Port `80` meşgulse `PORT=8080 node server.js` şeklinde farklı bir port belirtebilirsiniz.)

> **Not:** Windows yönetici izni olmadan tekil soketlerin bayt sayaçlarını (`SetPerTcpConnectionEStats`) kilitlediği için Download/Upload hızları süreç düzeyindeki I/O sayaçlarından, gelen/giden uzak IP bağlantıları ise doğrudan soket düzeyinden okunur.
