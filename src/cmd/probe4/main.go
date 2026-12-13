// 第四轮探测：验证「先访问首页拿到 oai-did 等 Cookie，再进行匿名会话初始化，
// /backend-anon/* 就能通」这个说法。
//
// 动机：cmd/probe 裸打 /backend-anon/* 全部 401。如果带上首页下发的 Cookie 后能变 200，
// 说明 Sentinel 探测这条路是通的（只是缺前置步骤）；如果仍是 401，说明这条路本身不成立，
// 不该往 nodechecker 里加。
//
// 全部匿名、只读：不登录、不发对话。
package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"encoding/json"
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

type step struct {
	name   string
	method string
	url    string
	body   string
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

	groups, _ := parser.ParseSources(cfg.Inputs)
	var entries []parser.NodeEntry
	for _, g := range groups {
		entries = append(entries, g.Entries...)
	}
	fmt.Printf("总节点数 = %d\n", len(entries))
	if len(entries) == 0 {
		os.Exit(1)
	}

	// 判活
	aliveCh := make(chan parser.NodeEntry, len(entries))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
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
			req, _ := http.NewRequestWithContext(ctx, "GET", "https://chatgpt.com/cdn-cgi/trace", nil)
			req.Header.Set("User-Agent", ua)
			resp, err := cli.HTTPClient(10*time.Second, 2).Do(req)
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 8192))
			_ = resp.Body.Close()
			aliveCh <- e
		}(e)
	}
	wg.Wait()
	close(aliveCh)

	var live []parser.NodeEntry
	for e := range aliveCh {
		live = append(live, e)
	}
	fmt.Printf("可用节点 = %d\n\n", len(live))

	// 关键指标：三种调用方式下 /backend-anon/me 的状态码
	type outcome struct {
		node       string
		cookieNames string
		meNoJar    int
		meJar      int
		meJarErr   string
		prepareJar int
		prepareBody string
		sessionBody string
	}
	var outs []outcome

	for _, e := range live {
		cli, err := proxyclient.New(e.RawConfig, nil)
		if err != nil {
			continue
		}
		o := outcome{node: e.Name}

		// 1) 不带 Cookie：直接打 /backend-anon/me
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		req, _ := http.NewRequestWithContext(ctx, "GET", "https://chatgpt.com/backend-anon/me", nil)
		req.Header.Set("User-Agent", ua)
		req.Header.Set("Accept", "application/json")
		if resp, err := cli.HTTPClient(14*time.Second, 2).Do(req); err == nil {
			o.meNoJar = resp.StatusCode
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
		}
		cancel()

		// 2) 带 Cookie：首页 → session → /backend-anon/me → sentinel prepare
		jar, _ := cookiejar.New(nil)
		hc := cli.HTTPClient(14*time.Second, 2)
		hc.Jar = jar

		get := func(url string) (int, string) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
			req.Header.Set("User-Agent", ua)
			req.Header.Set("Accept", "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8")
			req.Header.Set("Accept-Language", "en-US,en;q=0.9")
			resp, err := hc.Do(req)
			if err != nil {
				return 0, "ERR:" + err.Error()
			}
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
			_ = resp.Body.Close()
			return resp.StatusCode, string(b)
		}

		get("https://chatgpt.com/")
		_, o.sessionBody = get("https://chatgpt.com/api/auth/session")

		// 记录拿到的 Cookie 名
		var names []string
		for _, u := range []string{"https://chatgpt.com/", "https://chatgpt.com/api/auth/session"} {
			parsed, err := http.NewRequest("GET", u, nil)
			if err != nil {
				continue
			}
			for _, c := range jar.Cookies(parsed.URL) {
				names = append(names, c.Name)
			}
		}
		o.cookieNames = strings.Join(names, ",")

		o.meJar, _ = get("https://chatgpt.com/backend-anon/me")

		// sentinel prepare（带 Cookie 与同源头）
		func() {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			payload := `{"p":"gAAAAACZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"}`
			req, _ := http.NewRequestWithContext(ctx, "POST",
				"https://chatgpt.com/backend-anon/sentinel/chat-requirements/prepare",
				bytes.NewBufferString(payload))
			req.Header.Set("User-Agent", ua)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json")
			req.Header.Set("Origin", "https://chatgpt.com")
			req.Header.Set("Referer", "https://chatgpt.com/")
			resp, err := hc.Do(req)
			if err != nil {
				o.prepareJar = -1
				o.prepareBody = "ERR:" + clip(err.Error(), 80)
				return
			}
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
			_ = resp.Body.Close()
			o.prepareJar = resp.StatusCode
			o.prepareBody = string(b)
		}()

		cli.Close()
		outs = append(outs, o)
		fmt.Printf("--- %s\n", o.node)
		fmt.Printf("    cookie: %s\n", o.cookieNames)
		fmt.Printf("    me(无Cookie)=%d  me(带Cookie)=%d  prepare(带Cookie)=%d\n",
			o.meNoJar, o.meJar, o.prepareJar)
		fmt.Printf("    prepare 响应长度=%d 前200字符: %s\n", len(o.prepareBody), clip(o.prepareBody, 200))
	}

	// 汇总：带 Cookie 前后 /backend-anon/me 的状态码分布
	fmt.Println("\n=== 汇总 ===")
	cnt := map[string]int{}
	for _, o := range outs {
		cnt[fmt.Sprintf("me无Cookie=%d", o.meNoJar)]++
		cnt[fmt.Sprintf("me带Cookie=%d", o.meJar)]++
		cnt[fmt.Sprintf("prepare带Cookie=%d", o.prepareJar)]++
	}
	keys := make([]string, 0, len(cnt))
	for k := range cnt {
		keys = append(keys, k)
	}
	for _, k := range keys {
		fmt.Printf("  %-24s n=%d\n", k, cnt[k])
	}

	// 关键：prepare 响应里到底有没有 difficulty，以及它是否区分节点
	fmt.Println("\n=== prepare 响应字段扫描 ===")
	hasDifficulty, hasPersona, hasToken := 0, 0, 0
	diffVals := map[string]int{}
	type parsed struct {
		Persona       string `json:"persona"`
		PrepareToken  string `json:"prepare_token"`
		Difficulty    any    `json:"difficulty"`
		Proofofwork   any    `json:"proofofwork"`
		Turnstile     any    `json:"turnstile"`
		SO            any    `json:"so"`
	}
	keySeen := map[string]int{}
	deepKeySeen := map[string]int{}
	for _, o := range outs {
		var p parsed
		if err := json.Unmarshal([]byte(o.prepareBody), &p); err != nil {
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(o.prepareBody), &m) == nil {
			for k := range m {
				keySeen[k]++
			}
			// 递归收集所有嵌套 key（看 difficulty 是否藏在子对象里）
			var walk func(v any)
			walk = func(v any) {
				switch tv := v.(type) {
				case map[string]any:
					for k, vv := range tv {
						deepKeySeen[k]++
						walk(vv)
					}
				case []any:
					for _, vv := range tv {
						walk(vv)
					}
				}
			}
			walk(any(m))
		}
		if p.Persona != "" {
			hasPersona++
		}
		if p.PrepareToken != "" {
			hasToken++
		}
		if p.Difficulty != nil {
			hasDifficulty++
			b, _ := json.Marshal(p.Difficulty)
			diffVals[string(b)]++
		}
	}
	fmt.Println("  顶层所有 key（出现次数）：")
	for k, c := range keySeen {
		fmt.Printf("      %-24s n=%d\n", k, c)
	}
	fmt.Println("  嵌套所有 key（出现次数，用于确认 difficulty 不在子对象里）：")
	for k, c := range deepKeySeen {
		fmt.Printf("      %-24s n=%d\n", k, c)
	}
	fmt.Printf("  含 persona 字段      n=%d\n", hasPersona)
	fmt.Printf("  含 prepare_token 字段 n=%d\n", hasToken)
	fmt.Printf("  含 difficulty 字段    n=%d\n", hasDifficulty)
	for v, c := range diffVals {
		fmt.Printf("      difficulty=%s n=%d\n", clip(v, 200), c)
	}

	gotCookie := 0
	for _, o := range outs {
		if o.cookieNames != "" {
			gotCookie++
		}
	}
	fmt.Printf("  首页/session 确实下发 Cookie 的节点 = %d / %d\n", gotCookie, len(outs))
}
