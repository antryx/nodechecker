// 第三轮探测：量化「同一节点多次连接时，出口 IP / loc 会不会变」。
//
// 动机：cmd/probe2 两次运行里，DE_1 与 DE_2 的 api 落点 loc 在 SA 与 US 之间互换。
// 如果这是常态，那么「三域名 loc 不一致」就不能当作诊断依据——它会在生产里抖动。
//
// 只做 trace 采样，不碰业务端点，所以可以跑很多轮。
package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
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

// 每节点每域名采样轮数
const rounds = 8

var traceURLs = []struct{ name, url string }{
	{"chatgpt", "https://chatgpt.com/cdn-cgi/trace"},
	{"auth", "https://auth.openai.com/cdn-cgi/trace"},
	{"api", "https://api.openai.com/cdn-cgi/trace"},
}

func parseField(body, key string) string {
	for _, line := range strings.Split(body, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), key+"="); ok {
			return v
		}
	}
	return ""
}

// isCloudflareEgress 判断出口 IP 是否落在 Cloudflare 自家地址段。
// 这里只用前缀粗判（不追求完整列表）：目的只是区分「出口是 CF 自己」和「出口是普通机房」。
func isCloudflareEgress(ip string) bool {
	low := strings.ToLower(ip)
	for _, p := range []string{"104.28.", "2606:4700:", "2a06:98c1:", "172.6", "162.158.", "188.114.", "197.234.", "198.41."} {
		if strings.HasPrefix(low, p) {
			return true
		}
	}
	return false
}

type key struct{ node, domain string }

type stats struct {
	ips  map[string]int
	locs map[string]int
	errs int
	cf   int
	n    int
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

	// 判活：用 chatgpt trace（与项目判定一致）
	type alive struct {
		entry parser.NodeEntry
	}
	aliveCh := make(chan alive, len(entries))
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
			aliveCh <- alive{entry: e}
		}(e)
	}
	wg.Wait()
	close(aliveCh)

	var live []alive
	for a := range aliveCh {
		live = append(live, a)
	}
	fmt.Printf("可用节点 = %d\n每节点每域采样 %d 轮\n\n", len(live), rounds)

	data := map[key]*stats{}
	var mu sync.Mutex
	for _, a := range live {
		cli, err := proxyclient.New(a.entry.RawConfig, nil)
		if err != nil {
			continue
		}
		for r := 0; r < rounds; r++ {
			var wg2 sync.WaitGroup
			for _, t := range traceURLs {
				wg2.Add(1)
				go func(tname, turl string) {
					defer wg2.Done()
					ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
					defer cancel()
					req, _ := http.NewRequestWithContext(ctx, "GET", turl, nil)
					req.Header.Set("User-Agent", ua)
					resp, err := cli.HTTPClient(10*time.Second, 2).Do(req)
					mu.Lock()
					defer mu.Unlock()
					k := key{a.entry.Name, tname}
					if data[k] == nil {
						data[k] = &stats{ips: map[string]int{}, locs: map[string]int{}}
					}
					st := data[k]
					st.n++
					if err != nil {
						st.errs++
						return
					}
					b, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
					_ = resp.Body.Close()
					ip := parseField(string(b), "ip")
					loc := parseField(string(b), "loc")
					st.ips[ip]++
					st.locs[loc]++
					if isCloudflareEgress(ip) {
						st.cf++
					}
				}(t.name, t.url)
			}
			wg2.Wait()
			if r < rounds-1 {
				time.Sleep(1500 * time.Millisecond)
			}
		}
		cli.Close()
	}

	fmt.Println("=== 每节点 × 每域名：不同出口 IP 数 / 不同 loc 数 ===")
	// 按节点名排序输出，保证可比较
	names := make([]string, 0, len(live))
	for _, a := range live {
		names = append(names, a.entry.Name)
	}
	sort.Strings(names)

	type nodeSummary struct {
		maxIPs, maxLocs int
		cf              bool
	}
	summary := map[string]*nodeSummary{}
	for _, name := range names {
		fmt.Printf("  %s\n", name)
		summary[name] = &nodeSummary{}
		for _, t := range traceURLs {
			st := data[key{name, t.name}]
			if st == nil {
				continue
			}
			var ipList, locList []string
			for ip, c := range st.ips {
				ipList = append(ipList, fmt.Sprintf("%s×%d", ip, c))
			}
			for loc, c := range st.locs {
				locList = append(locList, fmt.Sprintf("%s×%d", loc, c))
			}
			sort.Strings(ipList)
			sort.Strings(locList)
			fmt.Printf("    %-8s 成功%d/%d  IP种类=%d  loc种类=%d  CF出口=%d/%d\n",
				t.name, st.n-st.errs, st.n, len(st.ips), len(st.locs), st.cf, st.n)
			fmt.Printf("             IP : %s\n", strings.Join(ipList, " "))
			fmt.Printf("             loc: %s\n", strings.Join(locList, " "))
			if len(st.ips) > summary[name].maxIPs {
				summary[name].maxIPs = len(st.ips)
			}
			if len(st.locs) > summary[name].maxLocs {
				summary[name].maxLocs = len(st.locs)
			}
			if st.cf > 0 {
				summary[name].cf = true
			}
		}
	}

	fmt.Println("\n=== 汇总 ===")
	var multiIP, multiLoc, cfNodes, total int
	for _, name := range names {
		s := summary[name]
		total++
		if s.maxIPs > 1 {
			multiIP++
		}
		if s.maxLocs > 1 {
			multiLoc++
		}
		if s.cf {
			cfNodes++
		}
	}
	fmt.Printf("  节点总数 = %d\n", total)
	fmt.Printf("  存在「同一域名多个出口 IP」的节点 = %d\n", multiIP)
	fmt.Printf("  存在「同一域名多个 loc」的节点    = %d\n", multiLoc)
	fmt.Printf("  出口落在 Cloudflare 网段的节点   = %d\n", cfNodes)
}
