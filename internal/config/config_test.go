package config

import "testing"

func TestValidate(t *testing.T) {
	ok := Config{Target: "https://t.example/", Proxy: "socks5://127.0.0.1:9050", Profile: "SAFE-ACTIVE", OASTDomain: "abc.oast.fun."}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	if !ok.Active() || ok.OASTDomain != "abc.oast.fun" || ok.Depth != 2 || ok.MaxPages != 50 || ok.Threads != 1 {
		t.Fatalf("defaults not applied: %+v", ok)
	}

	for name, cfg := range map[string]Config{
		"no target":    {},
		"bad scheme":   {Target: "ftp://t.example"},
		"bad profile":  {Target: "https://t", Profile: "aggressive"},
		"bad oast":     {Target: "https://t", OASTDomain: "http://x.oast.fun"},
		"bad provider": {Target: "https://t", AIProvider: "llama"},
		"bad proxy":    {Target: "https://t", Proxy: "ftp://p"},
	} {
		if err := cfg.Validate(); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}
