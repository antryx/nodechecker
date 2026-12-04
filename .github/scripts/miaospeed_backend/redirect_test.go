package main

import (
 "context"
 "io"
 "net"
 "net/http"
 "net/http/httptest"
 "net/url"
 "testing"

 "github.com/miaokobot/miaospeed/interfaces"
 "github.com/miaokobot/miaospeed/vendors"
)

type fakeVendor struct { dialed []string }
func (v *fakeVendor) Type() interfaces.VendorType {return interfaces.VendorClash}
func (v *fakeVendor) Status() interfaces.VendorStatus {return interfaces.VStatusOperational}
func (v *fakeVendor) Build(_ string,_ string) interfaces.Vendor {return v}
func (v *fakeVendor) ProxyInfo() interfaces.ProxyInfo {return interfaces.ProxyInfo{}}
func (v *fakeVendor) DialUDP(context.Context,string) (net.PacketConn,error) {panic("not called")}
func (v *fakeVendor) DialTCP(ctx context.Context, addr string, network interfaces.RequestOptionsNetwork) (net.Conn,error) {
 v.dialed=append(v.dialed,addr);u,e:=url.Parse(addr);if e!=nil{return nil,e};return (&net.Dialer{}).DialContext(ctx,"tcp",u.Host)
}
func TestRedirectUsesInitialURL(t *testing.T) {
 b:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){io.WriteString(w,"B")}));defer b.Close()
 a:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){w.Header().Set("Connection","close");if r.URL.Path=="/start"{http.Redirect(w,r,b.URL+"/final",http.StatusFound)} else {io.WriteString(w,"A")}}));defer a.Close()
 v:=&fakeVendor{}
 resp,redirects,err:=vendors.RequestUnsafe(context.Background(),v,&interfaces.RequestOptions{URL:a.URL+"/start",Network:interfaces.ROptionsTCP})
 if err!=nil {t.Fatal(err)};defer resp.Body.Close();body,_:=io.ReadAll(resp.Body)
 if string(body)!="A"||len(redirects)!=1||len(v.dialed)!=2||v.dialed[0]!=a.URL+"/start"||v.dialed[1]!=a.URL+"/start"{t.Fatalf("unexpected redirect result: body=%s redirects=%d dials=%d",body,len(redirects),len(v.dialed))}
 t.Log("observed original URL dialed again after cross-host redirect")
}
