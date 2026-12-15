// readiness is a fixed stdin consumer for sss-run; it never prints credentials.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

func main() {
	if len(os.Args) != 2 || os.Args[1] != "readiness" {
		os.Exit(2)
	}
	b, err := io.ReadAll(io.LimitReader(os.Stdin, 1025))
	token := strings.TrimSpace(string(b))
	if err != nil || len(b) > 1024 || len(token) != 64 || strings.IndexFunc(token, func(r rune) bool {
		return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f')
	}) >= 0 {
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://agent.bezrabotnyi.com/api/rag/qdrant-ready", nil)
	if err != nil {
		os.Exit(1)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	client := &http.Client{Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		fmt.Fprintln(os.Stderr, "readiness request failed")
		os.Exit(1)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "readiness status %d\n", res.StatusCode)
		os.Exit(1)
	}
	var response struct {
		Ready bool `json:"ready"`
	}
	if json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&response) != nil || !response.Ready {
		os.Exit(1)
	}
	fmt.Println("ready=true")
}
