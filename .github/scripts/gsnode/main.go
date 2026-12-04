package main
import (
 "context"
 "encoding/json"
 "errors"
 "fmt"
 "net"
 "net/http"
 "net/url"
 "os"
 "regexp"
 "strconv"
 "strings"
 "sync"
 "time"
 "gsprobe/internal/probe"
)
type key struct{}
type record struct { Provider,Method,Status string }
type guarded struct { base http.RoundTripper; mu sync.Mutex; data map[record]int; skipped int }
func (g *guarded) RoundTrip(req *http.Request)(*http.Response,error){
 if req.URL.Scheme!="https" {return nil,errors.New("HTTPS only")}
 if strings.HasPrefix(req.URL.Path,"/cdn-cgi/trace") {g.mu.Lock();g.skipped++;g.mu.Unlock();return nil,errors.New("trace disabled")}
 r,err:=g.base.RoundTrip(req);status:="error";if err==nil {status=strconv.Itoa(r.StatusCode)}
 provider,_:=req.Context().Value(key{}).(string)
 if provider!="" && (req.Method=="GET" || req.Method=="POST") {g.mu.Lock();g.data[record{provider,req.Method,status}]++;g.mu.Unlock()}
 return r,err
}
type evidence struct { Provider string `json:"provider"`; Method string `json:"method"`; Status string `json:"status"`; Count int `json:"count"` }
func main(){
 if len(os.Args)!=2 {fmt.Fprintln(os.Stderr,"proxy required");os.Exit(2)}
 host,port,err:=net.SplitHostPort(os.Args[1]);p,e:=strconv.Atoi(port);if err!=nil || host!="127.0.0.1" || e!=nil || p<1 || p>65535 {fmt.Fprintln(os.Stderr,"invalid proxy");os.Exit(2)}
 proxy,_:=url.Parse("http://"+os.Args[1]);tr:=http.DefaultTransport.(*http.Transport).Clone();tr.Proxy=func(*http.Request)(*url.URL,error){return proxy,nil}
 g:=&guarded{base:tr,data:map[record]int{}};http.DefaultTransport=g
 ctx,cancel:=context.WithTimeout(context.Background(),110*time.Second);defer cancel()
 results:=make([]probe.ComparisonResult,len(probe.ComparisonTargets));sem:=make(chan struct{},4);var wg sync.WaitGroup
 for i,target:=range probe.ComparisonTargets {wg.Add(1);go func(i int,t probe.ComparisonTarget){defer wg.Done();sem<-struct{}{};defer func(){<-sem}();c:=context.WithValue(ctx,key{},t.Name);results[i]=probe.ComparisonCheck(c,t)}(i,target)}
 wg.Wait(); var evidenceList []evidence
 for k,v:=range g.data {if regexp.MustCompile(`^(error|[1-5][0-9][0-9])$`).MatchString(k.Status){evidenceList=append(evidenceList,evidence{k.Provider,k.Method,k.Status,v})}}
 if err:=json.NewEncoder(os.Stdout).Encode(struct{Results []probe.ComparisonResult `json:"results"`; HTTP []evidence `json:"http"`; TraceSkipped int `json:"trace_skipped"`}{results,evidenceList,g.skipped});err!=nil {os.Exit(1)}
}
