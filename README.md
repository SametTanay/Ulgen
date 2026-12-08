# Ülgen

[![test](https://github.com/SametTanay/Ulgen/actions/workflows/test.yml/badge.svg)](https://github.com/SametTanay/Ulgen/actions/workflows/test.yml)

Go ile yazdığım bir web güvenlik tarayıcısı. Hedefi tarayıp sayfaları, formları ve parametreleri çıkarıyor, sonra OWASP Top 10 2025 başlıklarına göre kontrol ediyor. Bulguları text, JSON, CSV, Markdown ya da HTML rapor olarak veriyor.

Adı Ülgen. Altay-Türk mitolojisinde göğün ve iyiliğin tanrısı, kötülüğün tanrısı Erlik'in karşıtı. Aracı açığı kötü niyetli birinden önce bulmak için yazdım, ad buradan geliyor.

Yalnız sahibi olduğum ya da yazılı izin aldığım hedeflerde kullanıyorum. Denemelerimi kendi lab hedefimde ve DVWA'da yaptım.

![Lab hedefine karşı alınan HTML rapor](docs/rapor-ekran.png)

Kısaca:

- DVWA'da (low, oturum açık) 1 dakika 40 saniyede 31 bulgu çıkardı, 9'u High. SQLi, komut enjeksiyonu, LFI, yansıyan XSS ve brute-force korumasının olmadığını buldu.
- Aktif kontroller veri değiştirmiyor. İlk sürüm DVWA'da admin şifresini değiştirmişti. Ondan sonra yazdığım kurallar aşağıda.
- Aynı bulguyu tek kayıtta topluyor. Sayfadaki JS kütüphanelerini OSV.dev'den CVE ile eşleştiriyor. Şüpheli yanıtları istersem bir modele de yorumlatabiliyorum.
- Go ile yazıldı, tek dış bağımlılığı var. Windows, Linux ve macOS için hazır dosyalar [Releases](https://github.com/SametTanay/Ulgen/releases) sayfasında.

## Derleme

Go 1.23 veya üstü gerekiyor. Tek dış bağımlılık `golang.org/x/net/html`.

```
go build -o ulgen.exe ./cmd/ulgen
go test ./...
```

Derlemeden kurmak için:

```
go install github.com/SametTanay/Ulgen/cmd/ulgen@latest
```

## Kullanım

```
ulgen -target https://hedef.example
ulgen -target https://hedef.example -dirs -subdomains -format html -out rapor.html
ulgen -target http://127.0.0.1:8081/ -cookie "PHPSESSID=...; security=low" -profile safe-active
```

Tüm parametreler için `ulgen -h`, sürüm için `ulgen -version`.

## Nasıl çalışıyor

1. Ön kontrol: hedefe ulaşılamıyorsa tarama başlamadan duruyor.
2. Crawl: aynı origin içinde gezip linkleri, formları, script'leri topluyor. robots.txt ve sitemap.xml'i de okuyor. JS dosyalarındaki `fetch("/api/...")` gibi yolları da kuyruğa ekliyor. Logout linklerine gitmiyor, yoksa oturumlu tarama kendi oturumunu kapatıyordu.
3. Keşif (isteğe bağlı): `-dirs` ile wordlist'ten dizin ve dosya arıyor. Her şeye 200 dönen sunucularda (soft 404) sahte sonuçları rastgele yollarla karşılaştırıp ayıklıyor. `-subdomains` ile DNS üzerinden subdomain arıyor, wildcard kaydı ayıklıyor. Subdomainleri yalnız raporluyor, taramıyor.
4. Modüller: on OWASP modülü crawl sonucunu kullanıyor. Pasif taramada aynı anda çalışıyorlar. `safe-active` profilde ya da `-cookie` verildiğinde sırayla çalışıyorlar. Sebebi PHP'nin oturum kilidi: aynı oturumla gelen istekleri sıraya sokuyor, paralel modüller zaman tabanlı ölçümü bozuyordu. DVWA taraması bu yüzden 10 dakikayı geçip bitmiyordu, sıralı hâli 2 dakikadan kısa sürüyor.
5. Rapor: aynı bulgu birden çok sayfada çıkarsa tek kayıtta birleşiyor ("also on 12 other URL(s)").

İstekler worker havuzundan, gecikmeli ve tekrar denemeli geçiyor. Zaman aşımında tekrar denemiyor, yavaş bir yükü üç kez beklemenin anlamı yok. Hedef 429 dönerse ya da WAF sayfası gösterirse hız düşüyor, normal yanıtlarda eski hızına dönüyor.

## Profiller

`passive` (varsayılan): kök ve crawl sayfalarında pasif kontroller. Parametrelere yalnız zararsız bir işaretçi (`agp1a2b3c4d`) gönderip yansıyor mu diye bakıyor.

`safe-active`: tespit yükleri gönderiyor. Hiçbiri veri değiştirmiyor, silmiyor, dosya yazmıyor.

| Kontrol | Ne gönderiyor | Nasıl doğruluyor |
| --- | --- | --- |
| Hata tabanlı SQLi | `'`, `"`, `')` | DB hata mesajı yalnız yükle çıkıyorsa |
| Boolean SQLi | `1 AND 1=1` / `1 AND 1=2` | doğru koşul normal sayfaya benziyor, yanlış koşul farklı; iki tur |
| Zaman tabanlı SQLi | `SLEEP(4)`, `pg_sleep`, `WAITFOR DELAY` | 4 sn gecikme, 0 sn ile hızlı, tekrar 4 sn |
| Komut enjeksiyonu | `;sleep 4`, `$(sleep 4)` ... | aynı üç ölçüm |
| XSS | `agx...\"'<agx>` | tırnak ve `<` kodlanmadan dönüyorsa |
| SSTI | `{{1337*1337}}` ve benzerleri | yanıtta `1787569` |
| Dosya yolu geçişi (LFI) | `../../../../etc/passwd`, `..\..\windows\win.ini` | yanıtta `root:x:0:0:` ya da win.ini içeriği |
| Open redirect | `https://example.org/ag-redirect-...` | Location bu adrese gidiyorsa |
| SSRF | `http://<token>.<oast-domain>/` | yalnız `-oast-domain` verilirse; token raporda, etkileşimi OAST sunucusunda ben kontrol ediyorum |
| Brute-force koruması | var olmayan kullanıcıyla 6 yanlış giriş | 429, kilit, CAPTCHA ya da "too many" yoksa |
| Bozuk girdi | `id[]=1`, geçersiz UTF-8, 8 KB değer | normal değer 5xx vermiyor ama bozuk değer veriyorsa |

Brute-force kontrolünde bilerek var olmayan kullanıcı adı kullanıyorum. Böylece gerçek bir hesap kilitlenmiyor.

Yükler bir WAF ya da IDS sayfasına takılırsa (PHPIDS'in "Hacking attempt detected" sayfası gibi) rapora "Payloads blocked by a WAF/IDS" notu düşüyor. O noktalarda sonuç eksik demek.

### Uygulamayı değiştirmemek için kurallar

DVWA denemesinde kendi hatamı yakaladım. İlk sürüm, GET ile çalışan "şifre değiştir" formuna iki alanı da "1" olarak gönderdi ve admin şifresi değişti. Crawler da `security.php?phpids=on` bağlantısını izleyip PHPIDS'i açtı. Bunun üzerine şu kuralları ekledim:

- Crawler çıkış, silme, sıfırlama, kurulum yollarını ve bir ayarı açıp kapatan bağlantıları (`?x=on`, `?x=off`) izlemiyor, test edilecek endpoint listesine de almıyor. İlk düzeltmeden sonra bu ikinci kısmı unutmuştum: bağlantı izlenmiyordu ama A05 taban isteğinde `phpids=on` değerini gönderiyordu.
- İki ya da daha fazla parola alanı olan formlar (şifre değiştirme, kayıt) hiç gönderilmiyor.
- Adında delete, remove, reset, clear, drop, setup geçen alan, buton ya da yol varsa o form test edilmiyor.
- GET formları önce form olarak ele alınıyor. Aynı form link olarak da görülürse ikinci kez test edilmiyor. Eksik parametrelere farklı değerler veriliyor, eşleşmesi gereken iki alan tesadüfen eşleşmiyor.
- Brute-force kontrolü yalnız tek parola alanlı login formlarında çalışıyor.

Temiz bir DVWA'da yeniden taradım, tarama sonrası `admin/password` ile giriş hâlâ çalışıyor. Sonuçlar aşağıda, "DVWA denemesi" bölümünde.

## Modüller

| Modül | Kontroller |
| --- | --- |
| A01 Broken Access Control | riskli HTTP metodları, iki oturumla erişim karşılaştırması (`-cookie-a`, `-cookie-b`), dosya yolu geçişi (LFI), open redirect, OAST ile SSRF |
| A02 Security Misconfiguration | `.git`, `.env`, phpinfo, server-status, admin yolları, CORS, dizin listeleme, keşfedilen yedek ve config dosyaları, eksik güvenlik başlıkları |
| A03 Supply Chain | sayfalardaki JS kütüphanelerinin sürümü, OSV.dev'den CVE eşleştirme |
| A04 Cryptographic Failures | HTTP hedef, TLS sürümü, sertifika süresi, HSTS, HTTPS sayfada HTTP içerik |
| A05 Injection | yukarıdaki tablo |
| A06 Insecure Design | gizli form alanında fiyat, rol gibi iş değerleri |
| A07 Authentication Failures | HTTP üzerinden parola formu, cookie bayrakları, CSRF token'sız login, brute-force koruması |
| A08 Integrity Failures | SRI olmadan dış script |
| A09 Logging Failures | ayrıntılı hata sayfaları, gezinme sırasında 5xx |
| A10 Exceptional Conditions | HEAD isteğine 5xx, bozuk girdiye 5xx |

## CVE eşleştirme

A03, script adresinden kütüphaneyi ve sürümü çıkarıyor (`jquery-1.12.4.min.js`, `bootstrap@4.3.1`, `/ajax/libs/jquery/3.5.1/` gibi biçimler). Sonra OSV.dev'e soruyor. OSV'ye yalnız kütüphane adı ve sürüm gidiyor, hedefin adresi gitmiyor. İstemezsem `-cve=false`.

Canlı denemede jQuery 1.12.4 için dört kayıt geldi: CVE-2019-11358, CVE-2020-11022, CVE-2020-11023, CVE-2015-9251.

## AI analizi

Şüpheli yanıtları (403, 429, 5xx, SQL hata mesajları) bir modele yorumlatabiliyorum:

```
ulgen -target ... -ai-provider gemini -ai-key AIza...
ulgen -target ... -ai-provider openai        (anahtar OPENAI_API_KEY'den)
```

Model `score`, `category`, `confidence`, `note`, `action` alanlı JSON dönüyor. Cookie, Authorization ve sır benzeri değerler prompt'a girmeden temizleniyor. Anahtar yoksa ya da API hata verirse yerel heuristic analiz devreye giriyor.

## Lab hedefi

Denemek için kasıtlı zafiyetli küçük bir uygulama yazdım. Açıkların hepsi simülasyon: veritabanı ya da kabuk yok, yalnız 127.0.0.1'de dinliyor.

```
go run ./cmd/labtarget            (http://127.0.0.1:8099/)
ulgen -target http://127.0.0.1:8099/ -dirs -profile safe-active -oast-domain demo.oast.test -format html -out rapor.html
```

Bu hedefe karşı tarama 10 sayfa, 2 form, 6 endpoint ve 7 yol buldu. Rapor 37 bulgu verdi, 10'u High. Varsayılan 500 ms gecikmeyle yaklaşık 3 dakika sürüyor. Örnek raporlar `ornek-rapor/` klasöründe. `internal/app/app_test.go` aynı taramayı test olarak çalıştırıyor ve 21 bulgu türünün hepsinin raporda olduğunu kontrol ediyor.

## DVWA denemesi

Lab hedefim kendi yazdığım açıkları buluyordu, bu tek başına bir şey kanıtlamıyordu. Aracı gerçek bir zafiyetli uygulamada da denedim: DVWA, Docker'da, yalnız 127.0.0.1'de, güvenlik seviyesi low.

```
docker run -d --name ulgen-dvwa -p 127.0.0.1:8081:80 vulnerables/web-dvwa
ulgen -target http://127.0.0.1:8081/ -cookie "PHPSESSID=...; security=low" -depth 3 -max-pages 80 -dirs -profile safe-active -delay 100ms -format markdown -out dvwa-rapor.md
```

Tarama 29 sayfa, 15 form, 10 endpoint ve 9 yol buldu, yaklaşık 1 dakika 40 saniye sürdü. 31 bulgu verdi, 9'u High. Rapor `ornek-rapor/dvwa-rapor.md` ve `.json`.

| DVWA sayfası | Bulgu |
| --- | --- |
| SQL Injection | hata tabanlı SQLi (`id`) |
| SQL Injection (Blind) | boolean SQLi (`id`) |
| Brute Force | hata tabanlı SQLi (`username`), brute-force koruması yok |
| Command Injection | zaman tabanlı komut enjeksiyonu (`ip`) |
| File Inclusion | `/etc/passwd` içeriği döndü (`page`) |
| XSS (Reflected) | yansıyan XSS (`name`) |
| CSP Bypass | yansıyan XSS (`include`) |
| `/config/`, `/phpinfo.php` | dizin listeleme, açık phpinfo |

Bulamadıkları ve sebebi:

- CSRF ve Insecure CAPTCHA: ikisi de şifre değiştirme formu. Yukarıdaki kural gereği gönderilmiyor.
- Stored XSS: formda "Clear Guestbook" butonu var, form komple atlanıyor. Zaten kalıcı kayıt yazmak veri değiştirmek demek.
- DOM XSS ve JavaScript sayfası: açık tarayıcıda çalışan kodda. HTTP yanıtına bakan bir araç bunu görmüyor.
- File Upload: dosya yüklemiyorum.
- Weak Session IDs: bu sürümde oturum kimliği analizi yok.

Her taramadan sonra kontrol ettim: `admin/password` ile giriş çalışıyor, XSS sayfası PHPIDS engeline takılmıyor, sunucu loglarında `phpids=on` ya da `password_new=` isteği yok.

## Bilerek eklemediklerim

- TLS parmak izini (JA3) değiştirme. Bu bir tespit atlatma tekniği. Yetkili testte hedefin sahibi tarayıcıyı zaten biliyor, gerek yok.
- Varsayılan parola denemesi ve gerçek kullanıcı adıyla brute force. Gerçek hesapları kilitleyebilir.
- Veri değiştiren yükler (`DROP`, `UPDATE`, dosya yazma).
- Bulunan subdomainleri otomatik tarama. Kapsam kararını ben veriyorum.

## Proje yapısı

```
cmd/ulgen            CLI
cmd/labtarget        zafiyetli lab hedefi
internal/app         tarama akışı (CLI ve uçtan uca test bunu kullanıyor)
internal/crawler     crawl, form ve JS endpoint çıkarma
internal/discovery   dizin ve subdomain keşfi, gömülü wordlist'ler
internal/engine      worker havuzu, tekrar deneme, hız, bulgu birleştirme
internal/httpclient  HTTP istemcisi (proxy/SOCKS5, gövde, yönlendirmesiz istek)
internal/vulndb      OSV.dev istemcisi, kütüphane sürümü çıkarma
internal/ai          OpenAI ve Gemini analizcileri, heuristic yedek
internal/report      text/JSON/CSV/Markdown/HTML rapor
modules/a01..a10     OWASP modülleri
```

Geliştirme takibi `TRACKING.md` dosyasında.

Her gönderimde testler GitHub Actions'ta Linux ve Windows'ta çalışıyor. Yeni bir sürüm yayınladığımda beş platformun dosyalarını da Actions derleyip sürüme ekliyor.

## Lisans

MIT. Ayrıntı `LICENSE` dosyasında.
