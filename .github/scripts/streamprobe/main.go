// Run the original StreamProbe checker functions through an indexed proxy.
package main
import (
    "encoding/json"
    "fmt"
    "log"
    "os"
    "sort"
    "sync"
    "github.com/Peters-Pans/streamprobe/checkers"
)
type item struct {Group string `json:"group"`; Name string `json:"name"`;Status string `json:"status"`;Region string `json:"region,omitempty"`}
func main() {
    if len(os.Args)!=2 {log.Fatal("usage: probe http://127.0.0.1:port")}
    proxy:=os.Args[1]
    groups:=[]string{"global","na","eu","jp","tw","hk","kr","oa","sa","sea","openai"}
    results:=make([][]item,len(groups));sem:=make(chan struct{},3);var wg sync.WaitGroup
    for i,g:=range groups {wg.Add(1);go func(i int,g string){defer wg.Done();sem<-struct{}{};defer func(){<-sem}()
        log.Printf("group=%s start",g)
        var checks []checkers.CheckResult
        if g=="openai" {checks=checkers.CheckOpenAI(proxy)} else {checks=checkers.RunMediaRegion(g,proxy)}
        for _,r:=range checks {results[i]=append(results[i],item{g,r.Name,r.Status,r.Region})}
        log.Printf("group=%s complete count=%d",g,len(checks))
    }(i,g)}
    wg.Wait();out:=[]item{};for _,x:=range results {out=append(out,x...)}
    sort.Slice(out,func(i,j int)bool{if out[i].Group!=out[j].Group{return out[i].Group<out[j].Group};return out[i].Name<out[j].Name})
    if err:=json.NewEncoder(os.Stdout).Encode(out);err!=nil{fmt.Fprintln(os.Stderr,"output error");os.Exit(1)}
}
