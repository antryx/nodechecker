// Invoke one unmodified upstream provider with an explicit HTTP proxy and full
// debug logging. A separate process per check isolates upstream global state.
package main

import (
    "encoding/json"
    "fmt"
    "os"
    "runtime/debug"
    core "MediaUnlockTest/pkg/core"
    providers "MediaUnlockTest/pkg/providers"
)

type result struct {
    Name string `json:"name"`
    Status int `json:"status"`
    Region string `json:"region,omitempty"`
    Info string `json:"info,omitempty"`
    Error string `json:"error,omitempty"`
    Panic bool `json:"panic,omitempty"`
}

func main() {
    if len(os.Args) != 4 { fmt.Fprintln(os.Stderr, "usage: probe <proxy-url> <provider-name> <debug-log>"); os.Exit(2) }
    proxy, name, logfile := os.Args[1], os.Args[2], os.Args[3]
    // Only the local node-specific bridge is accepted. Never omit the proxy.
    if len(proxy) < len("http://127.0.0.1:1") || proxy[:len("http://127.0.0.1:")] != "http://127.0.0.1:" { fmt.Fprintln(os.Stderr, "invalid proxy"); os.Exit(2) }
    core.InitLogger("debug", logfile)
    core.HTTPProxy = proxy
    core.InitClients()
    lists := [][]providers.TestItem{providers.GlobeTests,providers.TaiwanTests,providers.HongKongTests,providers.JapanTests,providers.KoreaTests,providers.NorthAmericaTests,providers.SouthAmericaTests,providers.EuropeTests,providers.AfricaTests,providers.SouthEastAsiaTests,providers.OceaniaTests,providers.AITests}
    var found *providers.TestItem
    for _, list := range lists { for i := range list { if list[i].Name == name && list[i].Func != nil { found=&list[i]; break } }; if found != nil {break} }
    if found == nil || name == "DeepSeek" || name == "Hulu" || name == "Neon TV" || name == "Spotify Registration" || name == "Netflix CDN" { fmt.Fprintln(os.Stderr, "provider unavailable or excluded"); os.Exit(2) }
    out:=result{Name:name}
    func() {
        defer func() { if r:=recover(); r!=nil {out.Panic=true; out.Status=core.StatusFailed; out.Error=fmt.Sprint(r); core.LogError("provider panic: %v\n%s",r,debug.Stack())} }()
        core.ResetSessionHeaders()
        core.LogDebug("Calling provider: %s",name)
        r:=found.Func(core.AutoHttpClient)
        out.Status=r.Status;out.Region=r.Region;out.Info=r.Info
        if r.Err!=nil {out.Error=r.Err.Error()}
        core.LogDebug("Provider returned: %s -> Status: %d, Region: %s, Info: %s, Err: %v",name,r.Status,r.Region,r.Info,r.Err)
    }()
    if err:=json.NewEncoder(os.Stdout).Encode(out);err!=nil {fmt.Fprintln(os.Stderr,err);os.Exit(1)}
}
