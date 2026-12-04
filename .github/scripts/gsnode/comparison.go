package probe

// Comparison invokes upstream's original service dispatcher without the public-IP
// lookup and DNS-unlock classification performed by Services.Run.
import (
 "context"
 "regexp"
 "time"
)

type ComparisonTarget struct { Name, URL string }
type ComparisonResult struct { Provider string `json:"provider"`; Status string `json:"status"`; Region string `json:"region,omitempty"`; Positive bool `json:"positive"` }
var ComparisonTargets = []ComparisonTarget{
 {"Netflix","https://www.netflix.com/title/80018499"}, {"Disney+","https://www.disneyplus.com/"},
 {"YouTube Premium","https://www.youtube.com/premium"}, {"TikTok","https://www.tiktok.com/"},
 {"Spotify","https://www.spotify.com/"}, {"Prime Video","https://www.primevideo.com/"},
 {"Max","https://play.max.com/"}, {"Hulu","https://www.hulu.com/"},
 {"Paramount+","https://www.paramountplus.com/"}, {"Apple TV+","https://tv.apple.com/"},
 {"BBC iPlayer","https://www.bbc.co.uk/iplayer"}, {"DAZN","https://www.dazn.com/"},
 {"Abema","https://abema.tv/"}, {"ChatGPT","https://chatgpt.com/"},
 {"Claude","https://claude.ai/"}, {"Gemini","https://gemini.google.com/"},
 {"Microsoft Copilot","https://copilot.microsoft.com/"}, {"Reddit","https://www.reddit.com/"},
}
var comparisonRegion=regexp.MustCompile(`^[A-Z]{2,3}$`)
func ComparisonCheck(ctx context.Context, target ComparisonTarget) ComparisonResult {
 r:=checkMediaService(ctx,newMediaClient(8*time.Second,true),target.Name,target.URL,"")
 statuses:=map[string]string{"解锁":"unlocked","封禁":"blocked","失败":"failed","自制剧":"original","仅网页":"web_only","仅APP":"app_only"}
 status,ok:=statuses[r.Status];if !ok {status="other"}
 region:=r.Region;if !comparisonRegion.MatchString(region) {region=""}
 return ComparisonResult{Provider:target.Name,Status:status,Region:region,Positive:r.ScorePositive}
}
