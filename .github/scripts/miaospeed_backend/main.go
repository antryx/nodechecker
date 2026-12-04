// Direct, signed client for the pinned MiaoSpeed server. No raw node data in output.
package main

import (
 "encoding/json"
 "fmt"
 "net/http"
 "net/http/httptest"
 "os"
 "path/filepath"
 "regexp"
 "strconv"
 "strings"
 "time"
 "sync/atomic"

 "github.com/gorilla/websocket"
 "github.com/miaokobot/miaospeed/interfaces"
 "github.com/miaokobot/miaospeed/utils"
)
const token = "arena-test-runtime"
var names = []string{"Youtube","Disney+","OpenAI","Claude","Netflix","Bilibili","Copilot","TikTok","Viu"}
var files = []string{"youtube","disney+","openai","Claude","netflix","bilibili","copilot","tiktok","viu"}
var safe = regexp.MustCompile(`^[\pL\pN\pM\s+./():（）_\-🇦-🇿]*$`)
func die(s string) { fmt.Fprintln(os.Stderr,s); os.Exit(1) }
func read(path string) []byte { b,e:=os.ReadFile(path);if e!=nil{die("read failed: "+filepath.Base(path))};return b }
func clean(s string) string { s=strings.TrimSpace(s); if s=="" { return "EMPTY" }; if len([]rune(s))>45 || !safe.MatchString(s) {return "OTHER"};return s }
func reqBase() interfaces.SlaveRequest {return interfaces.SlaveRequest{Basics:interfaces.SlaveRequestBasics{ID:"audit",Invoker:"audit"},Vendor:interfaces.VendorClash,Configs:interfaces.SlaveRequestConfigs{TaskRetry:1}}}
func execute(r interfaces.SlaveRequest, signing string) ([]interfaces.SlaveProgress,*interfaces.SlaveTask,string) {
 c,_,err:=websocket.DefaultDialer.Dial("ws://127.0.0.1:8765/",nil);if err!=nil{die("ws dial failed")};defer c.Close()
 r.Challenge=utils.SignRequest(signing,&r)
 if c.WriteJSON(r)!=nil {die("ws write failed")};_ = c.SetReadDeadline(time.Now().Add(12*time.Minute))
 progress:=[]interfaces.SlaveProgress{}
 for {var x interfaces.SlaveResponse; if c.ReadJSON(&x)!=nil{die("ws read failed")};if x.Error!="" {return progress,nil,x.Error};if x.Progress!=nil {progress=append(progress,*x.Progress)};if x.Result!=nil{return progress,x.Result,""}}
}
func matrix(slot interfaces.SlaveEntrySlot) map[string]string {
 out:=map[string]string{};for _,m:=range slot.Matrices {var v interfaces.ScriptTestDS;if json.Unmarshal([]byte(m.Payload),&v)!=nil{die("matrix JSON invalid")}; out[v.Key]=clean(v.Text)};return out
}
func addScript(r *interfaces.SlaveRequest,id,content string) {r.Options.Matrices=append(r.Options.Matrices,interfaces.SlaveRequestMatrixEntry{Type:interfaces.MatrixScriptTest,Params:id});r.Configs.Scripts=append(r.Configs.Scripts,interfaces.Script{ID:id,Type:interfaces.STypeMedia,Content:content,TimeoutMillis:30000})}
func badNode() interfaces.SlaveRequestNode { return interfaces.SlaveRequestNode{Name:"bad",Payload:`{"name":"bad","type":"http","server":"127.0.0.1","port":1}`} }
func main(){
 if len(os.Args)!=4 {die("usage: client converted-clash identities web-script-dir")}
 r:=reqBase();var proxies struct{Proxies []map[string]any `json:"proxies"`};if json.Unmarshal(read(os.Args[1]),&proxies)!=nil{die("bad input")};var ids []struct{Index int `json:"index"`};if json.Unmarshal(read(os.Args[2]),&ids)!=nil || len(ids)!=len(proxies.Proxies){die("identities invalid")}
 for i,p:=range proxies.Proxies {name:=fmt.Sprintf("audit-%03d",ids[i].Index);p["name"]=name;b,e:=json.Marshal(p);if e!=nil{die("proxy marshal failed")};r.Nodes=append(r.Nodes,interfaces.SlaveRequestNode{Name:name,Payload:string(b)})}
 for i,n:=range names {addScript(&r,n,string(read(filepath.Join(os.Args[3],files[i]+".js"))))}
 _,_,badSig:=execute(r,"wrong-token");if !strings.Contains(badSig,"cannot verify") {die("bad signature was not rejected")}
 speed:=reqBase();speed.Options.Matrices=[]interfaces.SlaveRequestMatrixEntry{{Type:interfaces.MatrixAverageSpeed}};_,_,speedErr:=execute(speed,token);if !strings.Contains(speedErr,"speedtest is disabled") {die("disabled speed was not rejected")}
 bad:=r;bad.Nodes=[]interfaces.SlaveRequestNode{badNode()};badProgress,badResult,badErr:=execute(bad,token);if badErr!=""||badResult==nil||len(badProgress)!=1 {die("bad proxy task failed")};neg:=matrix(badProgress[0].Record);for _,n:=range names {if strings.Contains(neg[n],"解锁") || neg[n]=="" {die("bad proxy positive or missing")}}
 // Controlled local endpoint, not an external service. Demonstrates explicit
 // useHost bypass versus normal failed proxy, plus an engine exception.
 var hits atomic.Int32
 local:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){hits.Add(1);w.WriteHeader(204)}));defer local.Close()
 e:=reqBase();e.Nodes=[]interfaces.SlaveRequestNode{badNode()}
 addr:=strings.TrimPrefix(local.URL,"http://")
 addScript(&e,"proxied",`function handler(){let r=netcat(`+strconv.Quote(addr)+`,"GET / HTTP/1.0\r\n\r\n",{timeout:1000,retry:1});return r.error ? 'ERROR' : 'OK'}`)
 addScript(&e,"host",`function handler(){let r=netcat(`+strconv.Quote(addr)+`,"GET / HTTP/1.0\r\n\r\n",{useHost:true,timeout:1000,retry:1});return r.data.indexOf('204') >= 0 ? 'OK' : 'ERROR'}`)
 addScript(&e,"fetchhost",`function handler(){let r=fetch(`+strconv.Quote(local.URL)+`,{useHost:true,timeout:1000,retry:1});return r ? String(r.statusCode) : 'NULL'}`)
 addScript(&e,"throw",`function handler(){throw new Error('synthetic')}`)
 ep,er,ee:=execute(e,token);if ee!=""||er==nil||len(ep)!=1 {die("edge task failed")};ev:=matrix(ep[0].Record);if ev["proxied"]!="ERROR"||ev["host"]!="OK"||ev["fetchhost"]!="NULL"||ev["throw"]!="EMPTY" {die("unexpected edge result")}
 before:=hits.Load()
 extra:=reqBase();extra.Nodes=[]interfaces.SlaveRequestNode{badNode()};addScript(&extra,"chosen",`function handler(){return 'CHOSEN'}`)
 extra.Configs.Scripts=append(extra.Configs.Scripts,interfaces.Script{ID:"not-selected",Type:interfaces.STypeMedia,Content:`function handler(){netcat(`+strconv.Quote(addr)+`,"GET / HTTP/1.0\r\n\r\n",{useHost:true,timeout:1000,retry:1});return 'HIDDEN'}`,TimeoutMillis:30000})
 xp,xr,xe:=execute(extra,token);if xe!=""||xr==nil||len(xp)!=1||matrix(xp[0].Record)["chosen"]!="CHOSEN"||hits.Load()!=before+1 {die("unselected script observation failed")}
 progress,result,err:=execute(r,token);if err!=""||result==nil||len(progress)!=len(ids)||len(result.Results)!=len(ids){die("batch incomplete")}
 rows:=make([]map[string]any,len(ids)); seen:=map[int]bool{}; mismatch:=0
 for _,p:=range progress {if p.Index<0||p.Index>=len(ids)||seen[p.Index]{die("progress index invalid")};seen[p.Index]=true;expected:=fmt.Sprintf("audit-%03d",ids[p.Index].Index);valid:=p.Record.ProxyInfo.Name==expected;vals:=matrix(p.Record);if len(vals)!=len(names){die("matrix count invalid")}; rows[p.Index]=map[string]any{"index":ids[p.Index].Index,"valid_vendor_identity":valid,"node_type":clean(fmt.Sprint(proxies.Proxies[p.Index]["type"])),"values":vals};if !valid {mismatch++}}
 finalOrder:=[]int{};for _,slot:=range result.Results {var idx int;if _,e:=fmt.Sscanf(slot.ProxyInfo.Name,"audit-%d",&idx);e!=nil{idx=0};finalOrder=append(finalOrder,idx)}
 out:=map[string]any{"subscription":os.Getenv("SUBSCRIPTION_NAME"),"nodes":len(ids),"progress_count":len(progress),"final_count":len(result.Results),"invalid_vendor_identity":mismatch,"final_order":finalOrder,"bad_signature_rejected":true,"speed_disabled_rejected":true,"unselected_script_executed":true,"bad_proxy":neg,"edge":ev,"rows":rows}
 b,_:=json.Marshal(out);if os.WriteFile(filepath.Join(os.Getenv("RUNNER_TEMP"),"backend-result.json"),b,0600)!=nil {die("save failed")}
}
