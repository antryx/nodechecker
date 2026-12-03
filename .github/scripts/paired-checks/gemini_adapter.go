// Isolated comparison of the upstream browser region function, WITHOUT login.
package scan

import (
    "context"
    "encoding/json"
    "log"
    "os"
    "sync"
    "time"
)
type ComparisonNode struct {
    Index int `json:"index"`
    Name string `json:"name"`
    Server string `json:"server"`
    Port int `json:"socks_port"`
    Studio string `json:"studio"`
    Gemini string `json:"gemini"`
    Error string `json:"error,omitempty"`
}
func RunGuestComparison(manifest, output string) error {
    data,err:=os.ReadFile(manifest); if err!=nil {return err}
    var nodes []ComparisonNode
    if err=json.Unmarshal(data,&nodes);err!=nil{return err}
    br,err:=launch(true,"about:blank","--disable-quic","--disable-background-networking","--no-sandbox")
    if err!=nil{return err}; defer br.kill()
    var wg sync.WaitGroup
    sem:=make(chan struct{},4)
    for i:=range nodes {
        wg.Add(1)
        go func(i int){ defer wg.Done(); n:=&nodes[i]
            if n.Port==0 {n.Error="adapter unavailable";return}
            sem<-struct{}{};defer func(){<-sem}()
            log.Printf("node=%d browser guest checks start",n.Index)
            ctx,cancel:=context.WithTimeout(context.Background(),65*time.Second);defer cancel()
            res,e:=br.region(ctx,n.Port,[]Cookie{})
            if e!=nil {n.Error="browser or context error";log.Printf("node=%d browser guest checks error",n.Index);return}
            n.Studio=res.Studio;n.Gemini=res.Gemini
            log.Printf("node=%d studio=%s gemini=%s",n.Index,n.Studio,n.Gemini)
        }(i)
    }
    wg.Wait(); data,err=json.MarshalIndent(nodes,"","  ");if err!=nil{return err}
    return os.WriteFile(output,data,0600)
}
