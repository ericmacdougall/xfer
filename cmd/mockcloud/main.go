// mockcloud is a local zero-cost stand-in storage service for tests and benchmarks.
package main

import (
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"xfer/internal/backend/mockcloud"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:18080", "address")
	data := flag.String("data", "", "data dir (required unless -discard)")
	tokenFile := flag.String("token-file", "", "file holding the bearer token")
	discard := flag.Bool("discard", false, "hash and count part bytes but do not store them")
	fail := flag.Float64("fail-rate", 0, "probability of injected 503")
	lat := flag.Duration("latency", 0, "added latency per request")
	flag.Parse()
	tok := ""
	if *tokenFile != "" {
		b, err := os.ReadFile(*tokenFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		tok = strings.TrimSpace(string(b))
	}
	s, err := mockcloud.New(mockcloud.Options{DataDir: *data, Token: tok, Discard: *discard, FailRate: *fail, Latency: *lat})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	srv := &http.Server{Addr: *listen, Handler: s, ReadHeaderTimeout: 10 * time.Second}
	fmt.Fprintln(os.Stderr, "mockcloud listening on", *listen)
	fmt.Fprintln(os.Stderr, srv.ListenAndServe())
	os.Exit(1)
}
