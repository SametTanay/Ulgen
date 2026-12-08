# AI Analiz Stratejisi

## Analiz Akışı
1. Motor, bir `Injection` payload'u gönderir.
2. Sunucudan 500 Internal Server Error veya karmaşık bir WAF sayfası döner.
3. AI'ya şu JSON gönderilir: `{ "request": "...", "response_body": "...", "headers": "..." }`

## Prompt Template (Özet)
"Sen bir Bug Bounty uzmanısın. Yukarıdaki HTTP yanıtını analiz et. Bu bir WAF engellemesi mi (False Positive) yoksa veritabanı hatası mı (Potansiyel Açık)? 1-10 arası puanla."

## Token Tasarrufu Notu
Response body'nin tamamını AI'ya göndermek yerine sadece HTML'in `<title>` ve `<body>` içindeki kritik kısımları (regex ile temizlenmiş) gönderilecektir.