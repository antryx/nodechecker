package main
import("encoding/json";"net/http";"net/url";"os";"gsprobe/internal/probe")
func main(){u,e:=url.Parse(os.Args[1]);if e!=nil{panic(e)};http.DefaultTransport=&http.Transport{Proxy:http.ProxyURL(u)};json.NewEncoder(os.Stdout).Encode(probe.ArenaCompare())}
