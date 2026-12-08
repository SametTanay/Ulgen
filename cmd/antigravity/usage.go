package main

import (
	"flag"
	"fmt"
	"os"
)

func printUsage() {
	output := flag.CommandLine.Output()
	if output == nil {
		output = os.Stderr
	}

	fmt.Fprintln(output, `Antigravity CLI - Yetkili Web Guvenlik Tarayicisi

Kullanim:
  antigravity -target <URL> [parametreler]

En basit calistirma (crawl + pasif kontroller):
  antigravity -target https://authorized.example

Dizin ve subdomain kesfiyle:
  antigravity -target https://authorized.example -dirs -subdomains

Oturum acmis tarama (ornek: DVWA):
  antigravity -target http://127.0.0.1:8081/ -cookie "PHPSESSID=...; security=low"

Yikici olmayan aktif testler (SQLi, XSS, SSTI, komut enjeksiyonu, open redirect, brute-force korumasi):
  antigravity -target http://127.0.0.1:8081/ -profile safe-active

SSRF icin out-of-band prob (interactsh vb. kendi callback alan adiniz):
  antigravity -target https://authorized.example -profile safe-active -oast-domain abc123.oast.fun

Markdown / HTML rapor:
  antigravity -target https://authorized.example -format markdown -out report.md
  antigravity -target https://authorized.example -format html -out report.html

AI destekli analiz:
  antigravity -target https://authorized.example -ai-provider gemini -ai-key AIza...
  antigravity -target https://authorized.example -ai-provider openai   (anahtar OPENAI_API_KEY'den)

A01 iki oturum karsilastirmasi:
  antigravity -target https://authorized.example -cookie-a "session=..." -cookie-b "session=..."

Proxy (Burp) veya SOCKS5 ile:
  antigravity -target https://authorized.example -proxy http://127.0.0.1:8080
  antigravity -target https://authorized.example -proxy socks5://127.0.0.1:1080

Onemli:
  Bu arac yalnizca sahibi oldugunuz veya acik izin aldiginiz hedeflerde kullanilmalidir.
  Varsayilan profil (passive) yalnizca dusuk etkili istekler ve zararsiz yansima isaretcileri gonderir.
  safe-active profili veri degistirmeyen tespit yukleri gonderir; yine de yalnizca test ortaminda
  veya yazili izinle kullanin. Brute-force kontrolu var olmayan bir kullaniciyla 6 deneme yapar.

Parametreler:`)
	flag.PrintDefaults()
}
