// 第二轮独立探测：验证「节点被 Cloudflare 判到 SA/不同出口时，OpenAI API 调用是否真的会挂」。
//
// 与 cmd/probe 的区别：probe 只看 cdn-cgi/trace 的 ip/loc，probe2 真正去打
// 需要鉴权的业务端点，看 OpenAI 是回「缺 Authorization」还是「地区不支持」。
//
// 全部为匿名、只读探测：
//   - 不带任何 API Key / Cookie，不登录、不发对话
//   - GET /v1/models 携带假 key 与不携带假 key 各一次，用来区分
//     「401 缺鉴权（说明地区是通的）」和「403 地区封锁」
//   - 三域（chatgpt / auth / api）各采样 3 轮，看 loc 是稳定还是漂移
package main

import (
	"context"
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
		// 带假 key：部分地区对无 key 请求先回 401、对带 key 请求才暴露 403
		{"models.fakekey", "GET", "https://api.openai.com/v1/models", map[string]string{
			"Authorization": "Bearer sk-proj-000000000000000000000000000000000000000000000000",
			"OpenAI-Beta":   "assistants=v2",
		}, false},
		// 对话补全：更贴近真实业务
		{"chat.fakekey", "POST", "https://api.openai.com/v1/chat/completions", map[string]string{
			"Authorization": "Bearer sk-proj-000000000000000000000000000000000000000000000000",
			"Content-Type":  "application/json",
		}, false},
		// 登录入口：网页端真实用户必经路径，与 chatgpt.com 走不同入口
		{"auth.home", "GET", "https://auth.openai.com/", nil, false},
	}
}

type result struct {
	node   string
	ep     string
	code   int
	body   string
	err    string
	elapse float64
}

type sample struct {
	node, ep, ip, loc, err string
	warp, colo             string
	code                   int
}

// parseField 取 trace 里的任意 key=value
func parseField(body, key string) string {
	for _, line := range strings.Split(body, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), key+"="); ok {
			return v
		}
	}
	return ""
}

var traceURLs = []struct{ name, url string }{
	{"chatgpt", "https://chatgpt.com/cdn-cgi/trace"},
	{"auth", "https://auth.openai.com/cdn-cgi/trace"},
	{"api", "https://api.openai.com/cdn-cgi/trace"},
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

	// 第一轮：用 api.openai.com trace 判活（本轮要用到 api 域，
	// 判活就必须走 api 域，否则「别的域通、api 域不通」的节点会被误判成死节点）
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

	// 第二轮：业务端点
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
				fmt.Printf("    %-16s ERR  %s\n", ep.name, clip(r.err, 120))
				continue
			}
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
			_ = resp.Body.Close()
			cancel()
			r.code = resp.StatusCode
			r.body = string(b)
			all = append(all, r)
			fmt.Printf("    %-16s %3d  %6.0fms  %s\n", ep.name, r.code, el, clip(r.body, 130))
		}
		cli.Close()
		fmt.Println()
	}

	// 第三轮：三域 × 3 轮采样，看 loc 是否稳定
	fmt.Println("\n=== 三域 × 3 轮 trace 采样（看 loc/ip 是否漂移）===")
	var samples []sample
	for _, a := range live {
		cli, err := proxyclient.New(a.entry.RawConfig, nil)
		if err != nil {
			continue
		}
		for round := 1; round <= 3; round++ {
			var mu sync.Mutex
			var wg2 sync.WaitGroup
			for _, t := range traceURLs {
				wg2.Add(1)
				go func(tname, turl string) {
					defer wg2.Done()
					ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
					defer cancel()
					h := cli.HTTPClient(10*time.Second, 2)
					req, _ := http.NewRequestWithContext(ctx, "GET", turl, nil)
					req.Header.Set("User-Agent", ua)
					resp, err := h.Do(req)
					s := sample{node: a.entry.Name, ep: tname}
					if err != nil {
						s.err = clip(err.Error(), 60)
						mu.Lock()
						samples = append(samples, s)
						mu.Unlock()
						return
					}
					b, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
					_ = resp.Body.Close()
					s.code = resp.StatusCode
					s.ip, s.loc = parseTrace(string(b))
					s.warp = parseField(string(b), "warp")
					s.colo = parseField(string(b), "colo")
					mu.Lock()
					samples = append(samples, s)
					mu.Unlock()
				}(t.name, t.url)
			}
			wg2.Wait()
			if round < 3 {
				time.Sleep(2 * time.Second)
			}
		}
		cli.Close()
	}

	// samples 是 [node][round][ep] 展开，每节点 3 轮 × 3 域 = 9 条
	idx := 0
	for _, a := range live {
		fmt.Printf("  %s\n", a.entry.Name)
		for round := 1; round <= 3; round++ {
			row := map[string]sample{}
			for range traceURLs {
				if idx < len(samples) {
					s := samples[idx]
					row[s.ep] = s
					idx++
				}
			}
			cell := func(name string) string {
				s, ok := row[name]
				if !ok {
					return "缺失"
				}
				if s.err != "" {
					return "ERR:" + s.err
				}
				return fmt.Sprintf("%s/%s colo=%s warp=%s", s.loc, s.ip, s.colo, s.warp)
			}
			fmt.Printf("    轮%d  chatgpt=%-24s auth=%-24s api=%-24s\n", round, cell("chatgpt"), cell("auth"), cell("api"))
		}
	}

	fmt.Println("\n=== 三域 loc 一致性（按轮统计）===")
	idx = 0
	driftNodes := 0
	for _, a := range live {
		nodeDrift := false
		for round := 1; round <= 3; round++ {
			row := map[string]sample{}
			for range traceURLs {
				if idx < len(samples) {
					row[samples[idx].ep] = samples[idx]
					idx++
				}
			}
			locs := map[string]bool{}
			for _, name := range []string{"chatgpt", "auth", "api"} {
				if s, ok := row[name]; ok && s.err == "" {
					locs[s.loc] = true
				}
			}
			if len(locs) > 1 {
				nodeDrift = true
				var parts []string
				for _, name := range []string{"chatgpt", "auth", "api"} {
					if s, ok := row[name]; ok {
						parts = append(parts, fmt.Sprintf("%s=%s", name, s.loc))
					}
				}
				fmt.Printf("  ✗ %s 轮%d: %s\n", a.entry.Name, round, strings.Join(parts, " "))
			}
		}
		if nodeDrift {
			driftNodes++
		}
	}
	fmt.Printf("  三域 loc 不一致的节点数 = %d / %d\n", driftNodes, len(live))

	// 按 api 落点 loc 分组，看 /v1/models 结果
	fmt.Println("\n=== 按 api 首发落点 loc 分组，看 /v1/models 结果 ===")
	nodeLoc := map[string]string{}
	for _, a := range live {
		nodeLoc[a.entry.Name] = a.loc
	}
	type combo struct {
		loc  string
		ep   string
		code int
		err  bool
	}
	agg := map[combo]int{}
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

	// 地区封锁特征串扫描
	fmt.Println("\n=== 地区封锁特征串扫描 ===")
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

	out, _ := json.MarshalIndent(map[string]any{"results": all, "samples": samples}, "", " ")
	_ = os.WriteFile("/tmp/probe2-results.json", out, 0644)
	fmt.Println("\n完整结果已写入 /tmp/probe2-results.json")
}
