package probe

import (
    "context"
    "encoding/json"
    "fmt"
    "io"
    "net/http"
    "reflect"
    "strings"
    "testing"
)
type fakeTransport func(*http.Request) (*http.Response,error)
func (f fakeTransport) RoundTrip(r *http.Request)(*http.Response,error){return f(r)}
func response(r *http.Request,status int,body string)*http.Response{
    return &http.Response{StatusCode:status,Header:make(http.Header),Body:io.NopCloser(strings.NewReader(body)),Request:r}
}
func TestComparisonCountryOffline(t *testing.T) {
    t.Run("primary_preferred",func(t *testing.T){
        var hosts []string
        c:=&http.Client{Transport:fakeTransport(func(r *http.Request)(*http.Response,error){hosts=append(hosts,r.URL.Hostname());return response(r,200,`{"country":"US"}`),nil})}
        var value string;err:=Run(context.Background(),TypeCountry,c,nil,&value)
        if err!=nil||value!="US"||!reflect.DeepEqual(hosts,[]string{"speed.cloudflare.com"}){t.Fatalf("value=%q hosts=%v err=%v",value,hosts,err)}
    })
    t.Run("fallback_priority",func(t *testing.T){
        var hosts []string
        c:=&http.Client{Transport:fakeTransport(func(r *http.Request)(*http.Response,error){hosts=append(hosts,r.URL.Hostname());switch r.URL.Hostname(){case "speed.cloudflare.com":return response(r,503,`{}`),nil;case "api.ip.sb":return response(r,200,`{"country_code":"JP"}`),nil;default:return nil,fmt.Errorf("unexpected host")}})}
        var value string;err:=Run(context.Background(),TypeCountry,c,json.RawMessage(`{"timeout_ms":100}`),&value)
        if err!=nil||value!="JP"||!reflect.DeepEqual(hosts,[]string{"speed.cloudflare.com","api.ip.sb"}){t.Fatalf("value=%q hosts=%v err=%v",value,hosts,err)}
    })
    t.Run("all_fail",func(t *testing.T){
        var hosts []string
        c:=&http.Client{Transport:fakeTransport(func(r *http.Request)(*http.Response,error){hosts=append(hosts,r.URL.Hostname());return nil,fmt.Errorf("synthetic network error")})}
        var value string;err:=Run(context.Background(),TypeCountry,c,nil,&value)
        if err==nil||value!=""||!reflect.DeepEqual(hosts,[]string{"speed.cloudflare.com","api.ip.sb","api.myip.com"}){t.Fatalf("value=%q hosts=%v err=%v",value,hosts,err)}
    })
    t.Run("accepts_unvalidated_country",func(t *testing.T){
        c:=&http.Client{Transport:fakeTransport(func(r *http.Request)(*http.Response,error){return response(r,200,`{"country":"NOT-ISO"}`),nil})}
        var value string;err:=Run(context.Background(),TypeCountry,c,nil,&value)
        if err!=nil||value!="NOT-ISO"{t.Fatalf("value=%q err=%v",value,err)}
    })
    t.Run("accepts_302_without_location",func(t *testing.T){
        c:=&http.Client{Transport:fakeTransport(func(r *http.Request)(*http.Response,error){return response(r,302,`{"country":"US"}`),nil})}
        var value string;err:=Run(context.Background(),TypeCountry,c,nil,&value)
        if err!=nil||value!="US"{t.Fatalf("value=%q err=%v",value,err)}
    })
    t.Run("cancel_prevents_request",func(t *testing.T){
        ctx,cancel:=context.WithCancel(context.Background());cancel();called:=false
        c:=&http.Client{Transport:fakeTransport(func(r *http.Request)(*http.Response,error){called=true;return nil,fmt.Errorf("unexpected request")})}
        var value string;err:=Run(ctx,TypeCountry,c,nil,&value)
        if err!=context.Canceled||called {t.Fatalf("called=%v err=%v",called,err)}
    })
}
