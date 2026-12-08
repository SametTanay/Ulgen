# Antigravity CLI - Mimari Tasarım

## 1. Giriş Katmanı (CLI)
- `spf13/cobra` veya `urfave/cli` kullanılarak komut satırı argümanları yönetilir.
- Kullanıcıdan: Target URL, Thread sayısı, Delay, Proxy ve AI API anahtarı alınır.

## 2. Motor (Engine)
- **Worker Pool:** İş yükünü goroutine'ler arasında dağıtır.
- **Requester:** Özelleştirilmiş `http.Client`. TLS Fingerprinting ve Header Rotasyonu yapar.
- **Middlewares:** Her istekten önce Rate-Limiting ve Evasion (Atlatma) kontrollerini yapar.

## 3. Zafiyet Modülleri (Modules)
- Her OWASP başlığı için ayrı bir Go paketi (`/modules/a01`, `/modules/a05` vb.).
- Ortak bir `Scanner` interface'ini uygularlar.

## 4. Yapay Zeka Katmanı (AI Brain)
- Şüpheli dönen HTTP response'ları (403, 500, karmaşık JS kodları) AI API'sine iletilir.
- AI, bunun bir False-Positive mi yoksa gerçek bir açık mı olduğunu puanlar.