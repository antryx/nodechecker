package probe
import("context";"net/http";"time")
// Adapter calls the existing implementation; HTTP default transport is proxied by the caller.
func ArenaCompare() map[string]map[string]string {
 t:=[]struct{name,url string}{{"Netflix","https://www.netflix.com/title/80018499"},{"Disney+","https://www.disneyplus.com/"},{"YouTube Premium","https://www.youtube.com/premium"},{"TikTok","https://www.tiktok.com/"},{"Spotify","https://www.spotify.com/"},{"ChatGPT","https://chatgpt.com/"},{"Claude","https://claude.ai/"},{"Gemini","https://gemini.google.com/"}}
 c:=newMediaClient(8*time.Second,true);ret:=map[string]map[string]string{}
 for _,v:=range t {r:=checkMediaService(context.Background(),c,v.name,v.url,"");ret[v.name]=map[string]string{"status":r.Status,"region":r.Region}}
 return ret
}
var _ = http.MethodGet
