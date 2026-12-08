# OWASP 2025 Test Mantığı

| Kod | Başlık | Test Stratejisi |
| :--- | :--- | :--- |
| **A01** | Broken Access Control | Farklı cookie'lerle aynı URL'ye erişim (IDOR) ve yetkisiz metod (PUT/DELETE) denemeleri. |
| **A02** | Security Misconfig | `.env`, `.git`, `phpinfo`, varsayılan admin panelleri ve hata mesajları analizi. |
| **A03** | Supply Chain Failures | `cdnjs` veya `npm` kütüphanelerinin sürümlerini analiz edip CVE veritabanı ile eşleştirme. |
| **A04** | Crypto Failures | HTTPS sertifika analizi, zayıf şifreleme algoritmaları tespiti. |
| **A05** | Injection | SQLi (Time-based), XSS (Context-aware), OS Command Inj. için zararsız payload'lar. |
| **A06** | Insecure Design | İş mantığı hataları (Örn: Fiyat parametresini değiştirme denemesi). |
| **A07** | Auth Failures | Brute-force duyarlılığı, zayıf şifre politikası, session fixation. |
| **A08** | Integrity Failures | Serialize edilmiş verilerin (JSON/XML) manipülasyonu. |
| **A09** | Logging & Alerting | Uygulamanın hataları loglayıp loglamadığının (hata sayfaları üzerinden) analizi. |
| **A10** | Exceptional Cond. | Beklenmedik inputlarla (fuzzing) sistemin çökertilmesi veya bilgi sızdırılması. |