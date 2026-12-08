# Core Engine Teknik Detaylar

## Trafik Gizleme (Evasion) Planı
- **Header Rotasyonu:** Her istekte farklı `User-Agent`, `Referer`, `Accept-Language`.
- **Jittering:** Sabit gecikme yerine (örn: 500ms), rastgele aralıklar (örn: 450ms - 800ms).
- **TLS Fingerprinting:** Standart Go HTTP istemcisinin imzasını (JA3) değiştirerek WAF'ları şaşırtma.
- **Proxy Desteği:** SOCKS5 ve HTTP proxy listesi desteği.

## Performans
- Maksimum 50 eşzamanlı worker (Ayarlanabilir).
- RAM kullanımı için `sync.Pool` ile obje geri dönüşümü.