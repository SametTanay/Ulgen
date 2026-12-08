# Ülgen Zafiyet Tarayıcısı - Geliştirme Takip Dosyası

## Aşama 1: Temel Motor ve Altyapı (Core Engine)
- [x] Proje iskeletinin oluşturulması (Go mod init).
- [x] Yüksek performanslı asenkron HTTP Client modülünün yazılması (`fasthttp` veya özelleştirilmiş `net/http`).
- [x] Sistem kaynaklarını tüketmemek için Worker Pool mimarisinin kurulması.
- [x] Hedef sunucuyu yormamak ve bloklanmamak için dinamik Rate Limiter (Hız sınırlayıcı) ve Retry (Yeniden deneme) mekanizmalarının eklenmesi.
- [x] Dinamik User-Agent ve Custom Header yönetiminin ayarlanması.
- [x] `02_CORE_SPECS`: Header rotasyonu `User-Agent`, `Referer`, `Accept-Language` ve `Accept` için genişletildi.
- [x] `02_CORE_SPECS`: HTTP/HTTPS proxy listesi rotasyonu eklendi.
- [x] `02_CORE_SPECS`: Maksimum 50 worker sınırı config ve engine seviyesinde sabitlendi.
- [x] `02_CORE_SPECS`: Response body okumasında RAM kullanımını azaltmak için `sync.Pool` eklendi.
- [x] `02_CORE_SPECS`: SOCKS5 proxy desteği: ek bağımlılık gerekmedi, `net/http` `socks5://` ve `socks5h://` şemalarını doğrudan destekliyor (2026-12-08).
- [x] `02_CORE_SPECS`: TLS fingerprint/JA3 değiştirme değerlendirildi, **kapsam dışı** bırakıldı (2026-12-08). Bu bir tespit atlatma tekniği; yetkili testte hedef sahibi tarayıcıyı zaten tanıyor. Go'nun standart TLS istemcisi kullanılıyor.

## Aşama 2: Keşif ve Veri Toplama (Recon & Crawling)
- [x] Web Spider (Crawler) modülünün geliştirilmesi. → `internal/crawler`: aynı origin, BFS, derinlik/sayfa bütçesi, robots.txt + sitemap.xml tohumları, logout linklerini atlar (2026-12-08).
- [x] HTML Parse işlemleri ve Form/Input tespiti. → `golang.org/x/net/html`; form method/action, input/textarea/select/button, varsayılan değerler.
- [x] JavaScript dosyalarının çekilmesi ve içindeki gizli API endpoint'lerinin (Regex ile) bulunması. → harici ve satır içi script'ler, `fetch("/api/...")` gibi yollar crawl kuyruğuna ekleniyor.
- [x] Subdomain ve dizin (Directory Bruteforce) arayüzlerinin hazırlanması. → `internal/discovery`: `-dirs` (soft-404 ayıklama, dizin listeleme tespiti), `-subdomains` (wildcard DNS ayıklama). Gömülü wordlist'ler, `-wordlist` / `-sub-wordlist` ile değiştirilebilir. Subdomainler yalnız raporlanır, taranmaz.

## Aşama 3: Zafiyet Tespit Modülleri (OWASP Top 10 2025)
- [x] **A01: Broken Access Control:** IDOR tespiti için farklı yetkilere sahip oturumların (Cookie/Token) karşılaştırmalı analizi. → crawl edilen 20 sayfaya kadar; safe-active'te open redirect ve OAST ile SSRF probu (OWASP 2025 SSRF'yi A01'e taşıdı).
- [x] **A02: Security Misconfiguration:** Açık dizinler, gereksiz HTTP metodları, CORS (origin yansıtma + credentials), dizin listeleme, keşfedilen hassas dosyalar. Varsayılan şifre denemesi bilinçli olarak eklenmedi (gerçek hesapları kilitleyebilir).
- [x] **A03: Software Supply Chain Failures:** Kullanılan eski kütüphanelerin (JS/Header üzerinden) tespiti. → tüm crawl script'leri, sürüm çıkarma (`internal/vulndb/libs.go`).
- [x] **A04: Cryptographic Failures:** Hassas verilerin güvensiz aktarımı, zayıf SSL/TLS konfigürasyonlarının kontrolü.
- [x] **A05: Injection:** `-profile safe-active` ile hata tabanlı, boolean ve zaman tabanlı SQLi; yansıyan XSS; SSTI; zaman tabanlı komut enjeksiyonu. Zaman tabanlı bulgu üç ölçümle doğrulanıyor (N sn, 0 sn, N sn).
- [x] **A06 - A10:** A06 gizli form alanında fiyat/rol, A07 brute-force koruması ve CSRF'siz login formu, A08 tüm sayfalarda SRI, A09 tarama sırasında 5xx veren sayfalar, A10 bozuk girdiye 5xx (dizi parametre, geçersiz UTF-8, 8 KB değer). SSRF için OAST: `-oast-domain`.
- [x] `03_VULN_LOGIC`: A01-A10 için ortak `Scanner` arayüzünü kullanan modül paketleri CLI'ye bağlandı.
- [x] `03_VULN_LOGIC`: A01 için yetkili iki cookie ile erişim karşılaştırması ve `OPTIONS` metod analizi eklendi.
- [x] `03_VULN_LOGIC`: A02 için `.env`, `.git`, `phpinfo`, `server-status`, admin path, hata içeriği ve riskli metod ilanı kontrolleri genişletildi.
- [x] `03_VULN_LOGIC`: A03 için JS kütüphane/sürüm ve legacy runtime header tespiti eklendi.
- [x] `03_VULN_LOGIC`: A04 için HTTP/HTTPS, TLS sertifika, sertifika süresi, TLS sürümü ve HSTS kontrolleri eklendi.
- [x] `03_VULN_LOGIC`: A05 için pasif hata işareti ve zararsız reflected-parameter probu eklendi.
- [x] `03_VULN_LOGIC`: A06 için iş mantığı açısından hassas query/body anahtarlarının pasif tespiti eklendi.
- [x] `03_VULN_LOGIC`: A07 için login path, password-over-HTTP ve cookie attribute kontrolleri eklendi.
- [x] `03_VULN_LOGIC`: A08 için external script SRI kontrolü eklendi.
- [x] `03_VULN_LOGIC`: A09 için beklenen 404 yerine verbose error/5xx dönen sayfa kontrolü eklendi.
- [x] `03_VULN_LOGIC`: A10 için standart `HEAD` isteğine 5xx yanıt kontrolü eklendi.
- [x] `03_VULN_LOGIC`: A03 için canlı CVE veritabanı eşleştirme: OSV.dev `querybatch` + ayrıntı, önbellekli (`internal/vulndb/osv.go`). Yalnız kütüphane adı ve sürümü gönderiliyor; `-cve=false` ile kapanır. Canlı denemede jQuery 1.12.4 için 4 CVE döndü.
- [x] `03_VULN_LOGIC`: A05 aktif yükleri yalnız `-profile safe-active` ile açılıyor; varsayılan `passive` yalnız zararsız yansıma işaretçisi gönderiyor (testle doğrulandı). Veri değiştiren, silen ya da yığılmış sorgu çalıştıran yük yok.
- [x] `03_VULN_LOGIC`: Güvenli çalışma modeli: A07 brute-force kontrolü yalnız safe-active'te, **var olmayan** kullanıcı adıyla 6 deneme (gerçek hesap kilitlenmez), en çok 2 form. OAST probları yalnız kullanıcının verdiği `-oast-domain`'e gider ve token raporda yazılır.

## Aşama 4: Yapay Zeka Karar Mekanizması (AI Brain Integration)
- [x] Tarama motorundan gelen karmaşık ve şüpheli HTTP yanıtlarının toplanması.
- [x] OpenAI/Gemini API entegrasyonu. → `-ai-provider openai|gemini`, anahtar `-ai-key` ya da `OPENAI_API_KEY` / `GEMINI_API_KEY`.
- [x] Sisteme özel AI Prompt mühendisliği: "Bu HTTP yanıtı sence bir WAF engellemesi mi, yoksa başarılı bir SQL Syntax hatası mı? Açıkla."
- [x] AI kararına göre tespit motorunun bir sonraki adımını belirlemesi (Örn: "WAF algılandı, istek hızını düşür").
- [x] `04_AI_PROMPTS`: HTML `<title>` ve temizlenmiş kritik `<body>` özetiyle token tasarruflu prompt üretimi eklendi.
- [x] `04_AI_PROMPTS`: Authorization/Cookie/Set-Cookie ve secret-like değerler AI promptundan temizleniyor.
- [x] `04_AI_PROMPTS`: OpenAI Responses API analyzer entegrasyonu ve heuristic fallback eklendi.
- [x] `04_AI_PROMPTS`: AI çıktısı `score`, `category`, `confidence`, `note`, `action` JSON şemasına göre parse ediliyor.
- [x] `04_AI_PROMPTS`: `lower_request_rate` aksiyonu rate limiter üzerinde yavaşlatma davranışına bağlandı.
- [x] `04_AI_PROMPTS`: Prompt redaction ve OpenAI yanıt parse testleri eklendi.
- [x] `04_AI_PROMPTS`: Gemini adapter (`internal/ai/gemini.go`): `generateContent`, JSON yanıt modu, anahtar URL'de değil `x-goog-api-key` başlığında; hata olursa heuristic'e düşer.

## Aşama 5: Raporlama ve Çıktı (Reporting)
- [x] Tespit edilen bulguların Bug Bounty platformlarına sunulabilecek formatta (PoC adımları ile) derlenmesi.
- [x] JSON, CSV ve şık bir Markdown/HTML rapor çıktısı alınması.

## Aşama 6: Uçtan Uca Doğrulama ve Bakım (2026-12-08)
- [x] Motor: modüller `SiteScanner` ile crawl sonucunu alıyor; aynı bulgu birden çok URL'de çıkarsa tek kayıtta birleşiyor.
- [x] Uyarlanabilir hız: yalnız 429 ve WAF işaretleri yavaşlatıyor; sıradan 403 artık taramayı yavaşlatmıyor, normal yanıtlarda gecikme eski değerine iniyor. (Önceden lab taraması 266 sn sürüyordu, şimdi 12 sn.)
- [x] Hedefe hiç ulaşılamıyorsa boş rapor yerine `target unreachable` hatası.
- [x] Zafiyetli lab hedefi: `go run ./cmd/labtarget` (yalnız 127.0.0.1, tüm açıklar simülasyon).
- [x] Uçtan uca test `internal/app/app_test.go`: lab hedefindeki 21 bulgu türünün hepsi raporda.
- [x] README ve örnek raporlar (`ornek-rapor/`).

## Aşama 7: DVWA ile Gerçek Hedef Denemesi (2026-12-08)
- [x] DVWA (`vulnerables/web-dvwa`, yalnız 127.0.0.1:8081) oturumlu ve safe-active ile tarandı.
- [x] Bulunan hata: GET "şifre değiştir" formuna iki alan da "1" gitti, admin şifresi değişti; crawler `?phpids=on` bağlantısıyla PHPIDS'i açtı. Düzeltme:
  - crawler çıkış/silme/sıfırlama/kurulum yollarını ve `=on/off` ayar bağlantılarını izlemiyor ve endpoint olarak da kaydetmiyor (ikinci denemede A05 taban isteği `?phpids=on` göndermişti),
  - 2+ parola alanlı formlar, delete/reset/clear/setup adlı alan, buton ya da yol içeren formlar test edilmiyor,
  - GET formları önce form olarak alınıyor, aynı form link olarak tekrar test edilmiyor, eksik parametrelere farklı değerler veriliyor.
- [x] A01'e dosya yolu geçişi (LFI) kontrolü eklendi (`/etc/passwd`, `win.ini`).
- [x] WAF/IDS blok sayfası tanıma (`internal/waf`, PHPIDS dahil); engellenen noktalar raporda "Payloads blocked by a WAF/IDS".
- [x] Brute-force kontrolü sayfada zaten yazan kelimeleri (menüdeki "CAPTCHA") koruma saymıyor; yalnız tek parolalı login formları.
- [x] Alan adına göre varsayılan değer (`ip`/`host` → 127.0.0.1, `email`, `url`, `id`), zaman aşımında yeniden deneme yok.
- [x] safe-active ve oturumlu taramada modüller sırayla çalışıyor: PHP oturum kilidi aynı oturumdaki istekleri sıraya sokuyor, paralel modüller zaman tabanlı ölçümü bozuyordu.

## Aşama 8: Portföy ve v1.0.0 (2026-12-08)
- [x] HTML rapor yeniden tasarlandı: açık zemin, önem derecesine göre özet kutuları, modül dağılımı, renkli bulgu kartları. `TestRenderHTMLSummaryAndEscaping` özet sayılarını ve kaçışlamayı kontrol ediyor.
- [x] `-version` bayrağı; sürüm derleme anında `-ldflags "-X main.version=..."` ile yazılıyor.
- [x] README başına ekran görüntüsü (`docs/rapor-ekran.png`) ve kısa özet.
- [x] GitHub konu etiketleri ve Windows/Linux/macOS için hazır dosyalarla v1.0.0 sürümü.
