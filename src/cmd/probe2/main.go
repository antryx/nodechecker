// 第二轮独立探测：验证「节点被 Cloudflare 判到 SA/不同出口时，OpenAI API 调用是否真的会挂」。
//
// 与 cmd/probe 的区别：probe 只看 cdn-cgi/trace 的 ip/loc，probe2 真正去打
// 需要鉴权的业务端点，看 OpenAI 是回「缺 Authorization」还是「地区不支持」。
//
// 全部为匿名、只读探测：
//   - 不带任何 API Key / Cookie，不登录、不发对话
//   - GET /v1/models 携带假 key 与不携带假 key 各一次，用来区分
//     「401 缺鉴权（说明地区是通的）」和「403 地区封锁」
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/parser"
	"github.com/antryx/nodechecker/internal/proxyclient"
)

const (
	subA = "https://raw.githubusercontent.com/shaoyouvip/free/refs/heads/main/all.yaml"
	subB = "https://raw.githubusercontent.com/free-nodes/v2rayfree/refs/heads/main/sub"
)

const ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

type endpoint struct {
	name    string
	method  string
	url     string
	headers map[string]string
	trace   bool
}

// 只挑「能分辨地区封锁」的端点，不重复测 trace（probe 已覆盖）
func endpoints() []endpoint {
	return []endpoint{
		// 无 key：期望 401 invalid_api_key；若 403 unsupported_country 则是地区封锁
		{"models.nokey", "GET", "https://api.openai.com/v1/models", nil, false},
		// 带假 key：同上，但走的是「key 解析前先过地区检查」的路径，
		// 部分地区对无 key 请求先回 401、对带 key 请求才暴露 403
		{"models.fakekey", "GET", "https://api.openai.com/v1/models", map[string]string{
			"Authorization": "Bearer sk-proj-000000000000000000000000000000000000000000000000",
			"OpenAI-Beta":   "assistants=v2",
		}, false},
		// 对话补全：更贴近真实业务，地区封锁在此最明显
		{"chat.fakekey", "POST", "https://api.openai.com/v1/chat/completions", map[string]string{
			"Authorization": "Bearer sk-proj-000000000000000000000000000000000000000000000000",
			"Content-Type":  "application/json",
		}, false},
		// 登录入口：网页端真实用户必经路径，与 chatgpt.com 走不同入口
		{"auth.home", "GET", "https://auth.openai.com/", nil, false},
		{"auth.trace", "GET", "https://auth.openai.com/cdn-cgi/trace", nil, true},
		{"api.trace", "GET", "https://api.openai.com/cdn-cgi/trace", nil, true},
		{"chatgpt.trace", "GET", "https://chatgpt.com/cdn-cgi/trace", nil, true},
	}
}

type result struct {
	node   string
	ep     string
	code   int
	body   string
	err    string
	ip     string
	loc    string
	elapse float64
}

func parseTrace(body string) (ip, loc string) {
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "ip="); ok {
			ip = v
		}
		if v, ok := strings.CutPrefix(line, "loc="); ok {
			loc = v
		}
	}
	return
}

func clip(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", "")
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func uuidFromNode(s string) string {
	h := sha256.Sum256([]byte(s))
	b := h[:16]
	return fmt.Sprintf("%s-%s-%s-%s-%s",
		hex.EncodeToString(b[0:4]), hex.EncodeToString(b[4:6]),
		hex.EncodeToString(b[6:8]), hex.EncodeToString(b[8:10]),
		hex.EncodeToString(b[10:16]))
}

func main() {
	proxyclient.SetupMihomo([]string{"223.5.5.5", "1.1.1.1"}, false)
	cfg := config.DefaultConfig()
	cfg.Inputs.Subscriptions = []string{subA, subB}

	fmt.Println("=== 拉取订阅 ===")
	groups, warns := parser.ParseSources(cfg.Inputs)
	for _, w := range warns {
		fmt.Println("WARN:", w)
	}
	var entries []parser.NodeEntry
	for _, g := range groups {
		entries = append(entries, g.Entries...)
	}
	fmt.Printf("总节点数 = %d\n\n", len(entries))
	if len(entries) == 0 {
		os.Exit(1)
	}

	// 第一轮：用 api.openai.com trace 判活（这一轮要用到 api 域，
	// 所以判活就得走 api 域，否则会在别的域上通、api 域上不通的节点被误判成死节点）
	type alive struct {
		entry parser.NodeEntry
		ip    string
		loc   string
	}
	var (
		aliveCh = make(chan alive, len(entries))
		wg      sync.WaitGroup
		sem     = make(chan struct{}, 8)
	)
	for _, e := range entries {
		wg.Add(1)
		go func(e parser.NodeEntry) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if e.RawConfig == nil {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			cli, err := proxyclient.New(e.RawConfig, nil)
			if err != nil {
				return
			}
			defer cli.Close()
			h := cli.HTTPClient(10*time.Second, 2)
			req, _ := http.NewRequestWithContext(ctx, "GET", "https://api.openai.com/cdn-cgi/trace", nil)
			req.Header.Set("User-Agent", ua)
			resp, err := h.Do(req)
			if err != nil {
				return
			}
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
			_ = resp.Body.Close()
			ip, loc := parseTrace(string(b))
			aliveCh <- alive{entry: e, ip: ip, loc: loc}
		}(e)
	}
	wg.Wait()
	close(aliveCh)

	var live []alive
	for a := range aliveCh {
		live = append(live, a)
	}
	fmt.Printf("可用节点（api.openai.com trace 有响应）= %d / %d\n\n", len(live), len(entries))

	var all []result
	for _, a := range live {
		fmt.Printf("--- #%03d %s | api 落点 loc=%s ip=%s ---\n", a.entry.Index, a.entry.Name, a.loc, a.ip)
		cli, err := proxyclient.New(a.entry.RawConfig, nil)
		if err != nil {
			fmt.Printf("    建连失败: %v\n", err)
			continue
		}
		for _, ep := range endpoints() {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			var body io.Reader
			if ep.method == "POST" {
				body = strings.NewReader(`{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}],"max_tokens":1}`)
			}
			req, err := http.NewRequestWithContext(ctx, ep.method, ep.url, body)
			if err != nil {
				cancel()
				continue
			}
			req.Header.Set("User-Agent", ua)
			req.Header.Set("Accept", "application/json, text/plain, */*")
			req.Header.Set("Accept-Language", "en-US,en;q=0.9")
			for k, v := range ep.headers {
				req.Header.Set(k, v)
			}
			start := time.Now()
			h := cli.HTTPClient(14*time.Second, 2)
			resp, err := h.Do(req)
			el := float64(time.Since(start).Microseconds()) / 1000
			r := result{node: a.entry.Name, ep: ep.name, elapse: el}
			if err != nil {
				r.err = err.Error()
				cancel()
				all = append(all, r)
				fmt.Printf("    %-16s ERR  %s\n", ep.name, clip(r.err, 90))
				continue
			}
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
			_ = resp.Body.Close()
			cancel()
			r.code = resp.StatusCode
			r.body = string(b)
			if ep.trace {
				r.ip, r.loc = parseTrace(r.body)
			}
			all = append(all, r)
			fmt.Printf("    %-16s %3d  %6.0fms  %s\n", ep.name, r.code, el, clip(r.body, 130))
		}
		cli.Close()
		fmt.Println()
	}

	fmt.Println("=== 端点 × 状态码 分布 ===")
	type key struct {
		ep   string
		code int
	}
	cnt := map[key]int{}
	for _, r := range all {
		if r.err != "" {
			cnt[key{r.ep, -1}]++
			continue
		}
		cnt[key{r.ep, r.code}]++
	}
	seen := map[string]bool{}
	for _, r := range all {
		if seen[r.ep] {
			continue
		}
		seen[r.ep] = true
		fmt.Printf("  %s:\n", r.ep)
		for c := -1; c <= 600; c++ {
			if n, ok := cnt[key{r.ep, c}]; ok {
				label := fmt.Sprintf("%d", c)
				if c == -1 {
					label = "网络错误"
				}
				fmt.Printf("      %-8s n=%d\n", label, n)
			}
		}
	}

	// 关键：地区封锁特征串是否出现
	fmt.Println("\n=== 地区封锁特征串扫描（unsupported_country / disallowed_isp / country_region）===")
	hits := 0
	for _, r := range all {
		low := strings.ToLower(r.body)
		if strings.Contains(low, "unsupported_country") || strings.Contains(low, "disallowed_isp") ||
			strings.Contains(low, "country_region") || strings.Contains(low, "not available in your") {
			hits++
			fmt.Printf("  HIT %s / %s (code=%d): %s\n", r.node, r.ep, r.code, clip(r.body, 300))
		}
	}
	fmt.Printf("  命中数 = %d\n", hits)

	// 关键：api 判 SA 的节点，业务端点到底通不通
	fmt.Println("\n=== 按 api 落点 loc 分组，看 /v1/models 结果 ===")
	type combo struct {
		loc     string
		ep      string
		code    int
		errFlag bool
	}
	agg := map[combo]int{}
	nodeLoc := map[string]string{}
	for _, a := range live {
		nodeLoc[a.entry.Name] = a.loc
	}
	for _, r := range all {
		agg[combo{nodeLoc[r.node], r.ep, r.code, r.err != ""}]++
	}
	locs := map[string]bool{}
	for _, a := range live {
		locs[a.loc] = true
	}
	for loc := range locs {
		fmt.Printf("  loc=%s\n", loc)
		seenEp := map[string]bool{}
		for _, r := range all {
			if nodeLoc[r.node] != loc || seenEp[r.ep] {
				continue
			}
			seenEp[r.ep] = true
			if r.err != "" {
				fmt.Printf("      %-16s 网络错误 n=%d\n", r.ep, agg[combo{loc, r.ep, 0, true}])
				continue
			}
			fmt.Printf("      %-16s %3d n=%d\n", r.ep, r.code, agg[combo{loc, r.ep, r.code, false}])
		}
	}

	out, _ := json.MarshalIndent(all, "", " ")
	_ = os.WriteFile("/tmp/probe2-results.json", out, 0644)
	fmt.Println("\n完整结果已写入 /tmp/probe2-results.json")
}
