package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime/debug"
	"time"

	"github.com/SametTanay/Ulgen/internal/app"
	"github.com/SametTanay/Ulgen/internal/config"
	"github.com/SametTanay/Ulgen/internal/report"
)

// version is set at release time: go build -ldflags "-X main.version=v1.0.0"
var version = "dev"

// currentVersion falls back to the module version Go records on
// "go install ...@vX.Y.Z" when no -ldflags version was given.
func currentVersion() string {
	if version != "dev" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return version
}

func main() {
	var cfg config.Config
	var showVersion bool

	flag.Usage = printUsage
	flag.StringVar(&cfg.Target, "target", "", "Yetkili tarama hedefi. Ornek: https://example.com")
	flag.IntVar(&cfg.Threads, "threads", 10, "Eszamanli worker sayisi. 1-50 arasi kabul edilir.")
	flag.DurationVar(&cfg.Delay, "delay", 500*time.Millisecond, "Her istek oncesi temel bekleme suresi. Ornek: 500ms, 2s")
	flag.StringVar(&cfg.Proxy, "proxy", "", "Opsiyonel proxy veya virgulle ayrilmis liste: http://, https://, socks5://, socks5h://")
	flag.DurationVar(&cfg.Timeout, "timeout", 10*time.Second, "HTTP istek zaman asimi. Ornek: 10s, 30s")
	flag.StringVar(&cfg.Cookie, "cookie", "", "Tum isteklere eklenecek Cookie basligi (oturum acmis tarama icin).")
	flag.StringVar(&cfg.CookieA, "cookie-a", "", "A01 karsilastirmasi icin yetkili birinci session cookie.")
	flag.StringVar(&cfg.CookieB, "cookie-b", "", "A01 karsilastirmasi icin yetkili ikinci session cookie.")

	flag.BoolVar(&cfg.Crawl, "crawl", true, "Hedefi tarayip sayfa, form, parametre ve JS endpoint'lerini topla.")
	flag.IntVar(&cfg.Depth, "depth", 2, "Crawler link derinligi.")
	flag.IntVar(&cfg.MaxPages, "max-pages", 50, "Crawler'in en fazla cekecegi sayfa sayisi.")
	flag.BoolVar(&cfg.Dirs, "dirs", false, "Dizin/dosya kesfi (wordlist ile brute force).")
	flag.StringVar(&cfg.Wordlist, "wordlist", "", "Dizin kesfi icin wordlist dosyasi. Bos kalirsa gomulu liste kullanilir.")
	flag.BoolVar(&cfg.Subdomains, "subdomains", false, "DNS wordlist ile subdomain kesfi (yalnizca raporlanir, taranmaz).")
	flag.StringVar(&cfg.SubWordlist, "sub-wordlist", "", "Subdomain wordlist dosyasi. Bos kalirsa gomulu liste kullanilir.")

	flag.StringVar(&cfg.Profile, "profile", config.ProfilePassive, "Test profili: passive veya safe-active (yikici olmayan aktif yukler).")
	flag.StringVar(&cfg.OASTDomain, "oast-domain", "", "safe-active profilinde SSRF icin out-of-band callback alan adi (or. abc.oast.fun).")
	flag.BoolVar(&cfg.CVE, "cve", true, "Bulunan JS kutuphanelerini OSV.dev uzerinden CVE ile eslestir (yalniz ad+surum gonderilir).")

	flag.StringVar(&cfg.AIProvider, "ai-provider", "", "AI saglayici: openai veya gemini. Anahtar -ai-key ya da OPENAI_API_KEY / GEMINI_API_KEY.")
	flag.StringVar(&cfg.AIAPIKey, "ai-key", "", "Opsiyonel AI API anahtari. Verilmezse lokal heuristic analiz kullanilir.")
	flag.StringVar(&cfg.AIModel, "ai-model", "", "AI modeli. Bos kalirsa openai: gpt-5.4-mini, gemini: gemini-flash-latest.")

	flag.StringVar(&cfg.ReportFormat, "format", "text", "Rapor formati: text, json, csv, markdown, html")
	flag.StringVar(&cfg.ReportOutput, "out", "", "Raporun yazilacagi dosya yolu. Bos kalirsa ekrana basilir.")
	flag.BoolVar(&showVersion, "version", false, "Surumu yaz ve cik.")
	flag.Parse()

	if showVersion {
		fmt.Println("ulgen", currentVersion())
		return
	}

	if err := cfg.Validate(); err != nil {
		fmt.Fprintln(os.Stderr, "config error:", err)
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	result, err := app.Run(ctx, cfg, logf)
	if err != nil {
		fmt.Fprintln(os.Stderr, "scan error:", err)
		os.Exit(2)
	}

	payload, err := report.Render(result, cfg.ReportFormat)
	if err != nil {
		fmt.Fprintln(os.Stderr, "report error:", err)
		os.Exit(2)
	}

	if cfg.ReportOutput != "" {
		if err := os.WriteFile(cfg.ReportOutput, payload, 0600); err != nil {
			fmt.Fprintln(os.Stderr, "write report error:", err)
			os.Exit(1)
		}
		fmt.Println("Report written:", cfg.ReportOutput)
		return
	}

	fmt.Print(string(payload))
}

func logf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
}
