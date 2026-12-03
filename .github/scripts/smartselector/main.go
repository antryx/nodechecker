package main
import ("encoding/json";"log";"os";"github.com/Uddoo/mihomo-smart-selector/internal/scan")
func main(){if len(os.Args)!=2 {log.Fatal("usage: comparison http://127.0.0.1:port")};out,err:=scan.RunComparison(os.Args[1]);if err!=nil{log.Fatal(err)};if err=json.NewEncoder(os.Stdout).Encode(out);err!=nil{log.Fatal(err)}}
