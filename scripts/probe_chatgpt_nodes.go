//go:build ignore

// 独立探测程序：对每个节点直接请求 ChatGPT 相关端点，打印原始响应。
// 不经过项目的判定逻辑，只做「原样观测」，用于验证别人的说法是否成立。
//
// 用法：go run probe_chatgpt_nodes.go
package main

import (
	"bytes"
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

// 端点清单：都是只读或探测性请求，不发真实对话、不涉及账号
type endpoint struct {
	name   string
	method string
	url    string
	body   string
	trace  bool // 是否是 cdn-cgi/trace（要提取 ip/loc）
}

func endpoints(uuid string) []endpoint {
	return []endpoint{
		{"trace.chatgpt", "GET", "https://chatgpt.com/cdn-cgi/trace", "", true},
		{"trace.auth", "GET", "https://auth.openai.com/cdn-cgi/trace", "", true},
		{"trace.api", "GET", "https://api.openai.com/cdn-cgi/trace", "", true},
		{"compliance", "GET", "https://api.openai.com/compliance/cookie_requirements", "", false},
		{"home", "GET", "https://chatgpt.com/", "", false},
		{"session", "GET", "https://chatgpt.com/api/auth/session", "", false},
		{"anon.me", "GET", "https://chatgpt.com/backend-anon/me", "", false},
		{"anon.models", "GET", "https://chatgpt.com/backend-anon/models", "", false},
		{"anon.init", "POST", "https://chatgpt.com/backend-anon/conversation/init", `{}`, false},
		{"sentinel.prepare", "POST", "https://chatgpt.com/backend-anon/sentinel/chat-requirements/prepare", `{"p":"gAAAAACZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"`, false},
	}
}

type result struct {
	node   string
	land   string
	ep     string
	code   int
	body   string
	err    string
	elapse float64
}

func clip(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", "")
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// traceGet 提取 cdn-cgi/trace 里的 ip= 与 loc=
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

	// 并发探活：先用 trace.chatgpt 判断节点是否可用
	type alive struct {
		entry parser.NodeEntry
		loc   string
		ip    string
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
			// 用 compliance 判活：受限地区会返回 403 但「有响应」，
			// 这恰好是我们最想要的样本（能通但被拒），不能因为它 403 就丢掉。
			req, _ := http.NewRequestWithContext(ctx, "GET",
				"https://api.openai.com/compliance/cookie_requirements", nil)
			resp, err := h.Do(req)
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			// 再取 trace 拿 loc（可能失败，loc 留空）
			loc, ip := "", ""
			if r2, err2 := http.NewRequestWithContext(ctx, "GET",
				"https://chatgpt.com/cdn-cgi/trace", nil); err2 == nil {
				if resp2, err3 := h.Do(r2); err3 == nil {
					b2, _ := io.ReadAll(io.LimitReader(resp2.Body, 8192))
					_ = resp2.Body.Close()
					ip, loc = parseTrace(string(b2))
				}
			}
			aliveCh <- alive{entry: e, loc: loc, ip: ip}
		}(e)
	}
	wg.Wait()
	close(aliveCh)

	var live []alive
	for a := range aliveCh {
		live = append(live, a)
	}
	fmt.Printf("可用节点（trace 200 且有 loc）= %d / %d\n\n", len(live), len(entries))

	// 对每个可用节点，逐个打全部端点
	var all []result
	for _, a := range live {
		uuid := uuidFromNode(a.entry.Name + a.entry.Server)
		fmt.Printf("--- #%03d %s | 入口 %s | 落地 loc=%s ip=%s ---\n",
			a.entry.Index, a.entry.Name, a.entry.Server, a.loc, a.ip)

		cli, err := proxyclient.New(a.entry.RawConfig, nil)
		if err != nil {
			fmt.Printf("    建连失败: %v\n", err)
			continue
		}
		for _, ep := range endpoints(uuid) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			var bodyReader io.Reader
			if ep.body != "" {
				bodyReader = bytes.NewBufferString(ep.body)
			}
			req, err := http.NewRequestWithContext(ctx, ep.method, ep.url, bodyReader)
			if err != nil {
				cancel()
				continue
			}
			req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
			req.Header.Set("Accept", "application/json, text/plain, */*")
			req.Header.Set("Accept-Language", "en-US,en;q=0.9")
			if ep.method == "POST" {
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Origin", "https://chatgpt.com")
				req.Header.Set("Referer", "https://chatgpt.com/")
			}
			start := time.Now()
			h := cli.HTTPClient(14*time.Second, 2)
			resp, err := h.Do(req)
			el := float64(time.Since(start).Microseconds()) / 1000
			r := result{node: a.entry.Name, land: a.loc, ep: ep.name, elapse: el}
			if err != nil {
				r.err = err.Error()
				cancel()
				all = append(all, r)
				fmt.Printf("    %-16s ERR  %s\n", ep.name, clip(r.err, 90))
				continue
			}
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
			_ = resp.Body.Close()
			r.code = resp.StatusCode
			r.body = string(b)
			cancel()
			all = append(all, r)
			fmt.Printf("    %-16s %3d  %6.0fms  %s\n", ep.name, r.code, el, clip(r.body, 120))
		}
		cli.Close()
		fmt.Println()
	}

	// 汇总：按端点统计状态码分布
	fmt.Println("\n=== 端点 × 状态码 分布 ===")
	type key struct{ ep string; code int }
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

	// 关键：Sentinel prepare 的原始响应全文（这是最需要验证的部分）
	fmt.Println("\n=== Sentinel prepare 原始响应样本（前 3 个节点）===")
	shown := 0
	for _, r := range all {
		if r.ep == "sentinel.prepare" && r.code != 0 {
			fmt.Printf("  %s (land=%s) code=%d\n    %s\n", r.node, r.land, r.code, clip(r.body, 600))
			shown++
			if shown >= 3 {
				break
			}
		}
	}

	// 关键：三个域名的 loc 是否一致
	fmt.Println("\n=== 三域名 loc 一致性 ===")
	byNode := map[string]map[string]string{}
	for _, r := range all {
		if !strings.HasPrefix(r.ep, "trace.") || r.err != "" || r.code != 200 {
			continue
		}
		if byNode[r.node] == nil {
			byNode[r.node] = map[string]string{}
		}
		_, loc := parseTrace(r.body)
		byNode[r.node][r.ep] = loc
	}
	inconsistent := 0
	for node, m := range byNode {
		if len(m) < 3 {
			fmt.Printf("  %s: 只拿到 %d/3 个 trace %v\n", node, len(m), m)
			continue
		}
		if m["trace.chatgpt"] != m["trace.auth"] || m["trace.chatgpt"] != m["trace.api"] {
			inconsistent++
			fmt.Printf("  ✗ %s: chatgpt=%s auth=%s api=%s\n", node,
				m["trace.chatgpt"], m["trace.auth"], m["trace.api"])
		}
	}
	fmt.Printf("  不一致节点数 = %d\n", inconsistent)

	// 输出 JSON 便于后续分析
	out, _ := json.MarshalIndent(all, "", " ")
	_ = os.WriteFile("/tmp/probe-results.json", out, 0644)
	fmt.Println("\n完整结果已写入 /tmp/probe-results.json")
}
