package probe
import (
 "context"
 "errors"
 "io"
 "net/http"
 "strings"
 "testing"
 "time"
)
type comparisonFake func(*http.Request)(*http.Response,error)
func (f comparisonFake) RoundTrip(r *http.Request)(*http.Response,error){return f(r)}
func comparisonResponse(code int,body string,req *http.Request)*http.Response{return &http.Response{StatusCode:code,Body:io.NopCloser(strings.NewReader(body)),Header:make(http.Header),Request:req}}
func TestComparisonBoundaries(t *testing.T){
 old:=http.DefaultTransport;defer func(){http.DefaultTransport=old}()
 client:=newMediaClient(8*time.Second,true);ctx:=context.Background()
 t.Run("generic challenge page is unlocked",func(t *testing.T){
  http.DefaultTransport=comparisonFake(func(r *http.Request)(*http.Response,error){return comparisonResponse(200,"captcha please verify",r),nil})
  got:=checkGenericMedia(ctx,client,"https://example.invalid/");if got.Status!="解锁" {t.Fatalf("got %+v",got)}
 })
 t.Run("youtube marker precedes HTTP 403",func(t *testing.T){
  http.DefaultTransport=comparisonFake(func(r *http.Request)(*http.Response,error){if strings.Contains(r.URL.Path,"trace") {return nil,errors.New("disabled")};return comparisonResponse(403,"YouTube Premium",r),nil})
  got:=checkYouTubePremium(ctx,client);if got.Status!="解锁" {t.Fatalf("got %+v",got)}
 })
 t.Run("chatgpt two 500 responses considered unlocked",func(t *testing.T){
  http.DefaultTransport=comparisonFake(func(r *http.Request)(*http.Response,error){if strings.Contains(r.URL.Path,"trace") {return nil,errors.New("disabled")};return comparisonResponse(500,"server error",r),nil})
  got:=checkChatGPT(ctx,client);if got.Status!="解锁" {t.Fatalf("got %+v",got)}
 })
 t.Run("both Netflix titles 404 imply originals",func(t *testing.T){
  http.DefaultTransport=comparisonFake(func(r *http.Request)(*http.Response,error){return comparisonResponse(404,"not found",r),nil})
  got:=checkNetflix(ctx,client);if got.Status!="自制剧" {t.Fatalf("got %+v",got)}
 })
 t.Run("Disney transport failure becomes blocked",func(t *testing.T){
  http.DefaultTransport=comparisonFake(func(r *http.Request)(*http.Response,error){return nil,errors.New("synthetic network failure")})
  got:=checkDisneyPlus(ctx,client);if got.Status!="封禁" {t.Fatalf("got %+v",got)}
 })
 t.Run("Gemini ordinary page becomes blocked",func(t *testing.T){
  http.DefaultTransport=comparisonFake(func(r *http.Request)(*http.Response,error){return comparisonResponse(200,"ordinary page",r),nil})
  got:=checkGemini(ctx,client);if got.Status!="封禁" {t.Fatalf("got %+v",got)}
 })
}
