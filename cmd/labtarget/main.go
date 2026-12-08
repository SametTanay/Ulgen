// Command labtarget serves the deliberately vulnerable demo application on
// 127.0.0.1 only, for trying the scanner without touching anyone else.
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/SametTanay/Hacktool/internal/labtarget"
)

func main() {
	port := flag.Int("port", 8099, "port on 127.0.0.1")
	flag.Parse()
	addr := fmt.Sprintf("127.0.0.1:%d", *port)
	log.Printf("vulnerable lab target on http://%s/ (local only, all flaws simulated)", addr)
	server := &http.Server{Addr: addr, Handler: labtarget.Handler(time.Second), ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(server.ListenAndServe())
}
