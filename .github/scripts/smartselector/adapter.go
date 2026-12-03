// Comparison-only adapter. Uses original strict-check function, not Delay,
// ranking, switching, monitoring, provider health, throughput or timing.
package scan
import (
    "context"
    "fmt"
    "net"
    "net/http"
    "net/url"
    "os"
    "sync"
    "time"
    "github.com/Uddoo/mihomo-smart-selector/internal/config"
    "github.com/Uddoo/mihomo-smart-selector/internal/model"
)
type comparisonResult struct {
    Profile string `json:"profile"`
    Kind string `json:"kind"`
    Check model.StrictCheck `json:"check"`
}
type debugTransport struct { base http.RoundTripper }
func (t debugTransport) RoundTrip(req *http.Request)(*http.Response,error){
    resp,err:=t.base.RoundTrip(req)
    if err!=nil {fmt.Fprintf(os.Stderr,"HTTP method=%s host=%s result=error\n",req.Method,req.URL.Hostname());return resp,err}
    fmt.Fprintf(os.Stderr,"HTTP method=%s host=%s status=%d\n",req.Method,req.URL.Hostname(),resp.StatusCode)
    return resp,nil
}
func RunComparison(proxy string)([]comparisonResult,error){
    u,err:=url.Parse(proxy)
    if err!=nil || u.Scheme!="http" || u.Host=="" || u.User!=nil {return nil,fmt.Errorf("invalid local HTTP proxy")}
    cfg:=config.Defaults()
    m:=NewManager(cfg,nil,nil)
    transport:=&http.Transport{Proxy:http.ProxyURL(u),DisableKeepAlives:true,DialContext:(&net.Dialer{Timeout:time.Duration(cfg.Scanner.TimeoutMS)*time.Millisecond}).DialContext}
    defer transport.CloseIdleConnections()
    client:=&http.Client{Timeout:time.Duration(cfg.Scanner.TimeoutMS+1000)*time.Millisecond,Transport:debugTransport{transport}}
    profiles:=[]string{"chatgpt","claude","claude-api","gemini","aistudio","deepseek","mistral","youtube","apple-tv","netflix","disney-plus","max","prime-video","spotify","tiktok","bahamut"}
    type job struct {profile,kind string;probe config.StrictProbe}
    var jobs []job
    for _,id:=range profiles {
        p,e:=cfg.ProbeProfileByID(id);if e!=nil{return nil,e}
        for _,v:=range p.Probes {jobs=append(jobs,job{id,"adapted_reachability",config.StrictProbe{Name:v.Name,URL:v.URL,ExpectedStatus:v.ExpectedStatus}})}
        for _,v:=range p.StrictProbes {jobs=append(jobs,job{id,"native_strict",v})}
    }
    out:=make([]comparisonResult,len(jobs));var wg sync.WaitGroup;sem:=make(chan struct{},4)
    for i,j:=range jobs {wg.Add(1);go func(i int,j job){defer wg.Done();sem<-struct{}{};defer func(){<-sem}()
        out[i]=comparisonResult{Profile:j.profile,Kind:j.kind,Check:m.runStrictCheck(context.Background(),client,j.probe)}
        fmt.Fprintf(os.Stderr,"CHECK profile=%s kind=%s status=%s http=%d\n",j.profile,j.kind,out[i].Check.Status,out[i].Check.ObservedStatus)
    }(i,j)}
    wg.Wait();return out,nil
}
