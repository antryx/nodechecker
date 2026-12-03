// Comparison harness: NekoSpeed's original subscription and checker functions,
// but no runner, bandwidth, latency, preflight or topology code paths.
package main

import (
    "context"
    "encoding/json"
    "fmt"
    "log"
    "os"
    "sync"
    "time"
    mihomolog "github.com/metacubex/mihomo/log"
    "nekospeed/internal/model"
    "nekospeed/internal/nodepool"
    "nekospeed/internal/subscription"
    "nekospeed/internal/unlock"
)

type result struct {
    Index int `json:"index"`
    Name string `json:"name"`
    Server string `json:"server"`
    Port string `json:"port"`
    Type string `json:"type"`
    Error string `json:"error,omitempty"`
    Media []model.UnlockResult `json:"media,omitempty"`
    AI []model.UnlockResult `json:"ai,omitempty"`
}

func test(node model.Node) (out result) {
    out=result{Index:node.Index, Name:node.Name, Server:node.Server, Port:fmt.Sprint(node.Raw["port"]),Type:fmt.Sprint(node.Raw["type"])}
    defer func(){if recover()!=nil {out.Error="node panic"; log.Printf("node=%d panic",node.Index)}}()
    dialer,err:=nodepool.NewDialer(node)
    if err!=nil {out.Error="proxy initialization failed"; log.Printf("node=%d failed to initialize proxy",node.Index);return}
    ctx,cancel:=context.WithTimeout(unlock.WithDebugNode(context.Background(),node.Index),120*time.Second)
    defer cancel()
    log.Printf("node=%d media and AI checks starting",node.Index)
    out.Media=unlock.RunMediaComparison(ctx,dialer)
    out.AI=unlock.RunAI(ctx,dialer)
    // Upstream Info may contain an arbitrary server message; never persist it.
    for i:=range out.Media {out.Media[i].Info=""}
    for i:=range out.AI {out.AI[i].Info=""}
    log.Printf("node=%d checks complete media=%d ai=%d",node.Index,len(out.Media),len(out.AI))
    return
}

func main() {
    if len(os.Args)!=3 {fmt.Fprintln(os.Stderr,"usage: comparison snapshot output.json");os.Exit(2)}
    mihomolog.SetLevel(mihomolog.DEBUG)
    nodes,_,err:=subscription.Load(os.Args[1])
    if err!=nil {fmt.Fprintln(os.Stderr,"subscription parse failed:",err);os.Exit(1)}
    if len(nodes)==0 {fmt.Fprintln(os.Stderr,"no nodes");os.Exit(1)}
    results:=make([]result,len(nodes))
    sem:=make(chan struct{},6)
    var wg sync.WaitGroup
    for i,node:=range nodes {
        wg.Add(1)
        go func(i int,n model.Node){ defer wg.Done(); sem<-struct{}{}; defer func(){<-sem}(); results[i]=test(n) }(i,node)
    }
    wg.Wait()
    data,err:=json.MarshalIndent(results,"","  ");if err!=nil {log.Fatal(err)}
    if err=os.WriteFile(os.Args[2],data,0600);err!=nil {log.Fatal(err)}
    log.Printf("complete: %d parsed nodes",len(nodes))
}
