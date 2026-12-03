// Adapter for testing single-egress probes through each node from an immutable
// subscription. Only HTTPS CONNECT is allowed; there is no DIRECT fallback.
package main

import (
    "context"
    "encoding/json"
    "fmt"
    "io"
    "log"
    "net"
    "net/http"
    "os"
    "os/signal"
    "syscall"
    "time"

    "github.com/antryx/nodechecker/internal/config"
    "github.com/antryx/nodechecker/internal/parser"
    "github.com/antryx/nodechecker/internal/proxyclient"
    mihomolog "github.com/metacubex/mihomo/log"
)

type record struct {
    Index int `json:"index"`
    Name string `json:"name"`
    Server string `json:"server"`
    Address string `json:"address,omitempty"`
    Error string `json:"error,omitempty"`
}

func main() {
    if len(os.Args) != 3 { log.Fatal("usage: bridge snapshot manifest") }
    cfg := config.DefaultConfig()
    proxyclient.SetupMihomo(cfg.Network.DNSServers, false)
    mihomolog.SetLevel(mihomolog.DEBUG)
    cfg.Inputs.LocalFiles = []string{os.Args[1]}
    cfg.Inputs.ExpandProviders = false
    groups, warnings := parser.ParseSources(cfg.Inputs)
    for _, w := range warnings { log.Printf("parser warning: %s", w) }
    if len(groups) != 1 || groups[0].Err != "" || len(groups[0].Entries) == 0 {
        log.Fatalf("unable to parse snapshot: %+v", groups)
    }
    var rows []record
    var clients []*proxyclient.Client
    for _, entry := range groups[0].Entries {
        row := record{Index: entry.Index, Name: entry.Name, Server: entry.Server}
        if entry.ParseError != "" { row.Error = entry.ParseError; rows = append(rows, row); continue }
        client, err := proxyclient.New(entry.RawConfig, nil)
        if err != nil { row.Error = err.Error(); rows = append(rows, row); continue }
        ln, err := net.Listen("tcp", "127.0.0.1:0")
        if err != nil { client.Close(); row.Error = err.Error(); rows = append(rows, row); continue }
        row.Address = ln.Addr().String()
        clients = append(clients, client)
        index := row.Index
        srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
            if req.Method != http.MethodConnect { http.Error(w, "CONNECT required", http.StatusMethodNotAllowed); return }
            ctx, cancel := context.WithTimeout(req.Context(), 8*time.Second)
            defer cancel()
            conn, err := client.Transport.DialContext(ctx, "tcp", req.Host)
            if err != nil { log.Printf("node=%d CONNECT %s failed: %v", index, req.Host, err); http.Error(w, "proxy dial failed", http.StatusBadGateway); return }
            defer conn.Close()
            hijacker, ok := w.(http.Hijacker)
            if !ok { http.Error(w, "hijacking unavailable", http.StatusInternalServerError); return }
            local, rw, err := hijacker.Hijack()
            if err != nil { return }
            defer local.Close()
            if _, err = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil { return }
            if err = rw.Flush(); err != nil { return }
            log.Printf("node=%d CONNECT %s established", index, req.Host)
            done := make(chan struct{}, 1)
            go func() { _, _ = io.Copy(conn, rw); done <- struct{}{} }()
            _, _ = io.Copy(local, conn)
            _ = local.Close(); _ = conn.Close(); <-done
        })}
        go func() { if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed { log.Printf("proxy server: %v", err) } }()
        rows = append(rows, row)
    }
    data, err := json.MarshalIndent(rows, "", "  ")
    if err != nil { log.Fatal(err) }
    tmp := os.Args[2] + ".tmp"
    if err := os.WriteFile(tmp, data, 0600); err != nil { log.Fatal(err) }
    if err := os.Rename(tmp, os.Args[2]); err != nil { log.Fatal(err) }
    fmt.Printf("started %d indexed node adapters; no direct fallback\n", len(rows))
    stop := make(chan os.Signal, 1)
    signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
    <-stop
    for _, c := range clients { c.Close() }
}
