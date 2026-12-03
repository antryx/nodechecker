package main
import (
 "context"
 "encoding/json"
 "net/http"
 "net/url"
 "os"
 "time"
 "github.com/Au1rxx/free-vpn-subscriptions/pkg/unlock"
)
func main() {
 u,err:=url.Parse(os.Args[1]);if err!=nil {panic(err)}
 c:=&http.Client{Transport:&http.Transport{Proxy:http.ProxyURL(u)},Timeout:8*time.Second}
 json.NewEncoder(os.Stdout).Encode(unlock.Run(context.Background(),c,unlock.All(),8*time.Second))
}
