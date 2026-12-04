// Comparison harness: run upstream checkers directly, without speed/latency.
package main
import (
    "crypto/tls"
    "encoding/json"
    "fmt"
    "log"
    "net/http"
    "net/url"
    "os"
    "regexp"
    "sync"
    "time"
    "sublink/models"
    "sublink/services/unlock"
)
type transport struct{ base http.RoundTripper }
func (t transport) RoundTrip(req *http.Request)(*http.Response,error){
    r,e:=t.base.RoundTrip(req)
    if e!=nil {fmt.Fprintf(os.Stderr,"HTTP method=%s host=%s result=error\n",req.Method,req.URL.Hostname());return r,e}
    fmt.Fprintf(os.Stderr,"HTTP method=%s host=%s status=%d\n",req.Method,req.URL.Hostname(),r.StatusCode);return r,nil
}
func main(){
    if len(os.Args)!=2 {log.Fatal("usage: comparison http://127.0.0.1:port")}
    u,e:=url.Parse(os.Args[1]);if e!=nil || u.Scheme!="http" || u.Host=="" || u.User!=nil {log.Fatal("invalid proxy")}
    // Matches upstream runtime's insecure TLS and redirect policy, using the
    // indexed CONNECT bridge instead of a Mihomo adapter.
    tr:=&http.Transport{Proxy:http.ProxyURL(u),TLSClientConfig:&tls.Config{InsecureSkipVerify:true},TLSHandshakeTimeout:10*time.Second}
    defer tr.CloseIdleConnections()
    client:=&http.Client{Transport:transport{tr},Timeout:5*time.Second,CheckRedirect:func(req *http.Request,via []*http.Request)error{if len(via)>=5{return http.ErrUseLastResponse};return nil}}
    runtime:=unlock.UnlockRuntime{Client:client,Timeout:5*time.Second,LandingCountry:""}
    keys:=unlock.ListRegisteredUnlockProviders();if len(keys)!=7 {log.Fatalf("unexpected count %d",len(keys))}
    out:=make([]models.UnlockProviderResult,len(keys));sem:=make(chan struct{},3);var wg sync.WaitGroup
    re:=regexp.MustCompile(`^[A-Za-z]{2,3}$`)
    for i,k:=range keys {wg.Add(1);go func(i int,k string){defer wg.Done();sem<-struct{}{};defer func(){<-sem}()
        c,ok:=unlock.GetUnlockChecker(k);if !ok {out[i]=models.UnlockProviderResult{Provider:k,Status:"error"};return}
        r:=c.Check(runtime);r.Reason="";r.Detail="";if !re.MatchString(r.Region){r.Region=""};out[i]=r
        fmt.Fprintf(os.Stderr,"CHECK provider=%s status=%s\n",k,r.Status)
    }(i,k)}
    wg.Wait();if e=json.NewEncoder(os.Stdout).Encode(out);e!=nil{log.Fatal(e)}
}
