package platform
import (
    "io"
    "net/http"
    "strings"
    "testing"
)
type fakeTransport func(*http.Request) (*http.Response,error)
func (f fakeTransport) RoundTrip(r *http.Request)(*http.Response,error) {return f(r)}
func TestComparisonBoundaries(t *testing.T) {
 t.Run("openai_500_pages",func(t *testing.T){
  c:=&http.Client{Transport:fakeTransport(func(r *http.Request)(*http.Response,error){return &http.Response{StatusCode:500,Body:io.NopCloser(strings.NewReader("server error")),Header:make(http.Header),Request:r},nil})}
  r:=CheckOpenAI(c);if !r.Full {t.Fatalf("expected observed full: %+v",r)}
 })
 t.Run("spotify_language_not_country",func(t *testing.T){
  if got:=extractRegionFromPath("/en-us/page");got!="EN" {t.Fatalf("got %s",got)}
 })
 t.Run("tiktok_unvalidated_region",func(t *testing.T){
  c:=&http.Client{Transport:fakeTransport(func(r *http.Request)(*http.Response,error){return &http.Response{StatusCode:200,Body:io.NopCloser(strings.NewReader(`{"region":"GCP"}`)),Header:make(http.Header),Request:r},nil})}
  got,e:=CheckTikTok(c);if e!=nil || got!="GCP" {t.Fatalf("got %q %v",got,e)}
 })
}
