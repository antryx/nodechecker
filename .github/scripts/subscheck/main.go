// Harness for selected subs-check media functions, with fast.com disabled.
package main

import (
    "encoding/json"
    "errors"
    "fmt"
    "log"
    "net/http"
    "net/url"
    "os"
    "regexp"
    "sync"
    "time"
    "github.com/beck-8/subs-check/check/platform"
)
type record struct { Provider string `json:"provider"`; Status string `json:"status"`; Region string `json:"region,omitempty"` }
type transport struct { base http.RoundTripper; provider string }
func (t transport) RoundTrip(r *http.Request) (*http.Response,error) {
    if r.URL.Hostname()=="api.fast.com" { fmt.Fprintf(os.Stderr,"HTTP provider=%s method=%s host=%s result=blocked_speed_api\n",t.provider,r.Method,r.URL.Hostname()); return nil,errors.New("speed API intentionally disabled") }
    res,err:=t.base.RoundTrip(r)
    if err!=nil {fmt.Fprintf(os.Stderr,"HTTP provider=%s method=%s host=%s result=error\n",t.provider,r.Method,r.URL.Hostname());return res,err}
    fmt.Fprintf(os.Stderr,"HTTP provider=%s method=%s host=%s status=%d\n",t.provider,r.Method,r.URL.Hostname(),res.StatusCode);return res,nil
}
func main(){
    if len(os.Args)!=2 {log.Fatal("expected proxy")};u,e:=url.Parse(os.Args[1]);if e!=nil||u.Scheme!="http"||u.Host==""||u.User!=nil {log.Fatal("invalid proxy")}
    base:=&http.Transport{Proxy:http.ProxyURL(u),DisableKeepAlives:true};defer base.CloseIdleConnections()
    names:=[]string{"claude","disney","gemini","netflix_fallback","openai","spotify","tiktok","youtube"};out:=make([]record,len(names));var wg sync.WaitGroup
    validRegion:=regexp.MustCompile(`^[A-Z]{2,3}$`)
    for i,name:=range names {wg.Add(1);go func(i int,name string){defer wg.Done()
        c:=&http.Client{Transport:transport{base,name},Timeout:10*time.Second};x:=record{Provider:name,Status:"none"};var region string;var err error
        switch name {
        case "claude": region,err=platform.CheckClaude(c)
        case "gemini": region,err=platform.CheckGemini(c)
        case "spotify": region,err=platform.CheckSpotify(c)
        case "tiktok": region,err=platform.CheckTikTok(c)
        case "youtube": region,err=platform.CheckYoutube(c)
        case "netflix_fallback":
            r,e:=platform.CheckNetflix(c);err=e;if r!=nil {region=r.Region;switch {case r.Banned:x.Status="banned";case r.Full:x.Status="full";case r.OriginalsOnly:x.Status="originals"}}
        case "disney":
            r,e:=platform.CheckDisney(c);err=e;if r!=nil {region=r.Region;switch {case r.Banned:x.Status="banned";case r.Unlocked:x.Status="unlocked";case r.Soon:x.Status="soon"}}
        case "openai":
            r:=platform.CheckOpenAI(c);if r!=nil {region=r.Region;if r.Full{x.Status="full"}else if r.Web{x.Status="web"}}
        }
        if err!=nil{x.Status="error"} else if region!="" && x.Status=="none" && name!="netflix_fallback" && name!="openai" && name!="disney" {x.Status="region"}
        if validRegion.MatchString(region){x.Region=region}
        out[i]=x;fmt.Fprintf(os.Stderr,"CHECK provider=%s status=%s\n",name,x.Status)
    }(i,name)}
    wg.Wait();if err:=json.NewEncoder(os.Stdout).Encode(out);err!=nil {log.Fatal(err)}
}
