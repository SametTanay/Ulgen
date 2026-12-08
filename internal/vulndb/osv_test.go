package vulndb

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestOSVClientLookupCachingAndSeverityMapping(t *testing.T) {
	var batchCalls atomic.Int32
	var detailCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/querybatch":
			batchCalls.Add(1)
			var req osvBatchRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatalf("decode querybatch: %v", err)
			}
			if len(req.Queries) != 2 {
				t.Fatalf("expected 2 deduplicated queries, got %d", len(req.Queries))
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"results": [
					{"vulns": [{"id": "GHSA-zzzz-2222", "modified": "2024-01-01T00:00:00Z"}, {"id": "GHSA-aaaa-1111", "modified": "2024-01-01T00:00:00Z"}]},
					{}
				]
			}`))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/vulns/"):
			detailCalls.Add(1)
			id := strings.TrimPrefix(r.URL.Path, "/vulns/")
			w.Header().Set("Content-Type", "application/json")
			switch id {
			case "GHSA-aaaa-1111":
				_, _ = w.Write([]byte(`{
					"id": "GHSA-aaaa-1111",
					"summary": "XSS in jQuery",
					"aliases": ["CVE-2020-11022"],
					"database_specific": {"severity": "MODERATE"}
				}`))
			case "GHSA-zzzz-2222":
				_, _ = w.Write([]byte(`{
					"id": "GHSA-zzzz-2222",
					"summary": "Prototype pollution"
				}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := NewOSVClient(srv.URL, 5*time.Second)
	jqOld := Package{Ecosystem: "npm", Name: "jquery", Version: "1.12.4"}
	jqNew := Package{Ecosystem: "npm", Name: "jquery", Version: "3.7.1"}

	got, err := client.Lookup(context.Background(), []Package{jqOld, jqOld, jqNew})
	if err != nil {
		t.Fatalf("Lookup failed: %v", err)
	}
	if batchCalls.Load() != 1 {
		t.Fatalf("expected 1 querybatch call, got %d", batchCalls.Load())
	}
	if detailCalls.Load() != 2 {
		t.Fatalf("expected 2 vuln detail calls, got %d", detailCalls.Load())
	}

	vulns := got[jqOld]
	if len(vulns) != 2 {
		t.Fatalf("expected 2 vulns for jquery 1.12.4, got %d", len(vulns))
	}
	if vulns[0].ID != "GHSA-aaaa-1111" || vulns[0].Severity != "Medium" || vulns[0].Summary != "XSS in jQuery" {
		t.Fatalf("unexpected first sorted vuln: %+v", vulns[0])
	}
	if len(vulns[0].Aliases) != 1 || vulns[0].Aliases[0] != "CVE-2020-11022" {
		t.Fatalf("unexpected aliases: %+v", vulns[0].Aliases)
	}
	if vulns[1].ID != "GHSA-zzzz-2222" || vulns[1].Severity != "Unknown" {
		t.Fatalf("unexpected second sorted vuln: %+v", vulns[1])
	}
	if len(got[jqNew]) != 0 {
		t.Fatalf("expected 0 vulns for jquery 3.7.1, got %d", len(got[jqNew]))
	}

	// Second Lookup for cached packages must not send any HTTP request.
	gotCached, err := client.Lookup(context.Background(), []Package{jqOld, jqNew})
	if err != nil {
		t.Fatalf("cached Lookup failed: %v", err)
	}
	if batchCalls.Load() != 1 || detailCalls.Load() != 2 {
		t.Fatalf("expected cached Lookup to make 0 new HTTP requests, got batch=%d detail=%d", batchCalls.Load(), detailCalls.Load())
	}
	if len(gotCached[jqOld]) != 2 {
		t.Fatalf("expected 2 cached vulns, got %d", len(gotCached[jqOld]))
	}
}

func TestOSVClientDetailErrorFallsBackToIDOnly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/querybatch":
			_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"GHSA-broken"},{"id":"GHSA-good"}]}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/vulns/GHSA-good":
			_, _ = w.Write([]byte(`{"id":"GHSA-good","summary":"Known issue","database_specific":{"severity":"CRITICAL"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/vulns/GHSA-broken":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := NewOSVClient(srv.URL, 0)
	pkg := Package{Ecosystem: "npm", Name: "lodash", Version: "4.17.15"}

	res, err := client.Lookup(context.Background(), []Package{pkg})
	if err != nil {
		t.Fatalf("expected Lookup not to fail on detail error, got %v", err)
	}

	vulns := res[pkg]
	if len(vulns) != 2 {
		t.Fatalf("expected 2 vulns, got %d", len(vulns))
	}
	if vulns[0].ID != "GHSA-broken" || vulns[0].Summary != "" || len(vulns[0].Aliases) != 0 {
		t.Fatalf("expected ID-only fallback vuln for GHSA-broken, got %+v", vulns[0])
	}
	if vulns[1].ID != "GHSA-good" || vulns[1].Severity != "Critical" {
		t.Fatalf("unexpected GHSA-good vuln: %+v", vulns[1])
	}
}

func TestOSVClientQueryBatchFailureAndDetailLimit(t *testing.T) {
	t.Run("querybatch_error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
		}))
		defer srv.Close()

		client := NewOSVClient(srv.URL, time.Second)
		_, err := client.Lookup(context.Background(), []Package{{Ecosystem: "npm", Name: "axios", Version: "0.21.0"}})
		if err == nil {
			t.Fatal("expected error when querybatch fails")
		}
	})

	t.Run("max_20_details_per_package", func(t *testing.T) {
		var detailCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/querybatch" {
				var refs []string
				for i := 0; i < 25; i++ {
					refs = append(refs, fmt.Sprintf(`{"id":"GHSA-%04d"}`, i))
				}
				_, _ = w.Write([]byte(`{"results":[{"vulns":[` + strings.Join(refs, ",") + `]}]}`))
				return
			}
			if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/vulns/") {
				detailCalls.Add(1)
				id := strings.TrimPrefix(r.URL.Path, "/vulns/")
				_, _ = w.Write([]byte(fmt.Sprintf(`{"id":%q,"summary":"s","database_specific":{"severity":"HIGH"}}`, id)))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer srv.Close()

		client := NewOSVClient(srv.URL, time.Second)
		pkg := Package{Ecosystem: "npm", Name: "moment", Version: "2.19.0"}
		res, err := client.Lookup(context.Background(), []Package{pkg})
		if err != nil {
			t.Fatalf("Lookup failed: %v", err)
		}
		if detailCalls.Load() != 20 {
			t.Fatalf("expected at most 20 detail calls, got %d", detailCalls.Load())
		}
		if len(res[pkg]) != 25 {
			t.Fatalf("expected all 25 vuln entries present, got %d", len(res[pkg]))
		}
	})
}
