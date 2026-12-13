// 第五轮探测：取 sentinel prepare 响应里 proofofwork.difficulty 的真实取值分布。
//
// 背景：cmd/probe4 已证实——带上首页下发的 Cookie 后，27/28 个节点的
// /backend-anon/sentinel/chat-requirements/prepare 返回 200，
// 且响应里嵌套存在 proofofwork.difficulty 字段（上一轮说它「从未出现」是错的，
// 那是裸打 401 造成的假象）。
//
// 本程序只回答一个问题：difficulty 的取值是否随节点不同而不同。
// 如果 28 个节点全是同一个数，那么「difficulty 越小风险越高」在生产里无法用于分级。
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"sort"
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

type pow struct {
	Required   bool   `json:"required"`
	Difficulty string `json:"difficulty"`
}

type prepareResp struct {
	Persona      string          `json:"persona"`
	PrepareToken string          `json:"prepare_token"`
	Proofofwork  pow             `json:"proofofwork"`
	Turnstile    json.RawMessage `json:"turnstile"`
	SO           json.RawMessage `json:"so"`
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

	type row struct {
		node       string
		traceLoc   string
		persona    string
		difficulty string
		required   bool
		turnstile  string
		so         string
		err        string
	}
	var rows []row

	for _, e := range live {
		cli, err := proxyclient.New(e.RawConfig, nil)
		if err != nil {
			continue
		}
		r := row{node: e.Name}
		jar, _ := cookiejar.New(nil)
		hc := cli.HTTPClient(14*time.Second, 2)
		hc.Jar = jar

		get := func(url string) (int, string) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
			req.Header.Set("User-Agent", ua)
			req.Header.Set("Accept", "text/html,application/json;q=0.9,*/*;q=0.8")
			req.Header.Set("Accept-Language", "en-US,en;q=0.9")
			resp, err := hc.Do(req)
			if err != nil {
				return 0, ""
			}
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
			_ = resp.Body.Close()
			return resp.StatusCode, string(b)
		}

		get("https://chatgpt.com/")
		get("https://chatgpt.com/api/auth/session")

		// trace 落点（用于和 difficulty 做对照）
		_, tb := get("https://chatgpt.com/cdn-cgi/trace")
		for _, line := range strings.Split(tb, "\n") {
			if v, ok := strings.CutPrefix(strings.TrimSpace(line), "loc="); ok {
				r.traceLoc = v
			}
		}

		// prepare
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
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
			cancel()
			r.err = err.Error()
			rows = append(rows, r)
			cli.Close()
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
		_ = resp.Body.Close()
		cancel()
		cli.Close()

		var p prepareResp
		if resp.StatusCode != 200 {
			r.err = fmt.Sprintf("HTTP %d", resp.StatusCode)
			rows = append(rows, r)
			continue
		}
		if err := json.Unmarshal(b, &p); err != nil {
			r.err = "json: " + err.Error()
			rows = append(rows, r)
			continue
		}
		r.persona = p.Persona
		r.required = p.Proofofwork.Required
		r.difficulty = p.Proofofwork.Difficulty
		if len(p.Turnstile) > 0 {
			r.turnstile = string(p.Turnstile)
		}
		if len(p.SO) > 0 {
			r.so = string(p.SO)
		}
		rows = append(rows, r)
	}

	fmt.Println("=== 每节点 proofofwork 详情 ===")
	for _, r := range rows {
		if r.err != "" {
			fmt.Printf("  %-28s traceLoc=%-3s ERR %s\n", r.node, r.traceLoc, r.err)
			continue
		}
		fmt.Printf("  %-28s traceLoc=%-3s difficulty=%-8s required=%-5v persona=%-16s ts=%s so=%s\n",
			r.node, r.traceLoc, r.difficulty, r.required, r.persona,
			summ(r.turnstile), summ(r.so))
	}

	fmt.Println("\n=== difficulty 取值分布 ===")
	cnt := map[string]int{}
	for _, r := range rows {
		if r.err == "" {
			cnt[r.difficulty]++
		}
	}
	keys := make([]string, 0, len(cnt))
	for k := range cnt {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if k == "" {
			fmt.Printf("  <缺失> n=%d\n", cnt[k])
			continue
		}
		fmt.Printf("  difficulty=%s n=%d\n", k, cnt[k])
	}
	fmt.Printf("  不同取值个数 = %d\n", len(cnt))

	fmt.Println("\n=== persona / turnstile / so 分布（看是否有区分度）===")
	pc, tc, sc := map[string]int{}, map[string]int{}, map[string]int{}
	for _, r := range rows {
		if r.err != "" {
			continue
		}
		pc[r.persona]++
		tc[r.turnstile]++
		sc[r.so]++
	}
	fmt.Println("  persona:")
	for k, v := range pc {
		fmt.Printf("      %-20s n=%d\n", k, v)
	}
	fmt.Println("  turnstile:")
	for k, v := range tc {
		fmt.Printf("      %-46s n=%d\n", summ(k), v)
	}
	fmt.Println("  so:")
	for k, v := range sc {
		fmt.Printf("      %-46s n=%d\n", summ(k), v)
	}
}

// summ 只输出长度与前若干字节，避免 base64 大字段把日志撑爆
func summ(s string) string {
	if s == "" {
		return "-"
	}
	return fmt.Sprintf("len=%d/%s", len(s), clipstr(s, 40))
}

func clipstr(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}
