// Export node-checker parsed proxies only into ephemeral JSON (valid YAML).
package main
import (
 "encoding/json"
 "log"
 "os"
 "github.com/antryx/nodechecker/internal/config"
 "github.com/antryx/nodechecker/internal/parser"
)
func main(){
 if len(os.Args)!=4 {log.Fatal("usage: export <subscription> <temporary-clash-file> <temporary-identities>")}
 cfg:=config.DefaultConfig(); cfg.Inputs.LocalFiles=[]string{os.Args[1]};cfg.Inputs.ExpandProviders=false
 groups,_:=parser.ParseSources(cfg.Inputs); if len(groups)!=1 || groups[0].Err!="" {log.Fatal("subscription parse failed")}
 var proxies []map[string]any
 type id struct {Index int `json:"index"`; Name string `json:"name"`; Server string `json:"server"`}
 var ids []id
 for _,e:=range groups[0].Entries {if e.RawConfig==nil {continue};proxies=append(proxies,e.RawConfig);ids=append(ids,id{e.Index,e.Name,e.Server})}
 a,err:=json.Marshal(map[string]any{"proxies":proxies});if err!=nil {log.Fatal(err)};if err=os.WriteFile(os.Args[2],a,0600);err!=nil {log.Fatal(err)}
 b,err:=json.Marshal(ids);if err!=nil {log.Fatal(err)};if err=os.WriteFile(os.Args[3],b,0600);err!=nil {log.Fatal(err)}
 log.Printf("exported %d proxies; sensitive files are temporary",len(ids))
}
