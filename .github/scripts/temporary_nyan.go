package main
import (
 "encoding/json"
 "io"
 "os"
 log "github.com/sirupsen/logrus"
 "github.com/NyanChanMeow/region_restriction_check-go/pkg/medias"
)
func main() {
 l:=log.New();l.SetOutput(io.Discard)
 m:=medias.NewMediaConf();m.Logger=log.NewEntry(l);m.Timeout=10;m.Method="GET";m.Addr=os.Args[1]
 var r *medias.CheckResult
 switch os.Args[2] {case "hmt":r=medias.CheckBilibiliHKMCTW(m);case "tw":r=medias.CheckBilibiliTW(m);case "bahamut":r=medias.CheckBahamutAnime(m);default:os.Exit(2)}
 json.NewEncoder(os.Stdout).Encode(map[string]string{"result":r.Result,"message":r.Message})
}
