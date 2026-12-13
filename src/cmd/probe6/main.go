// 第六轮探测：判定 proofofwork.difficulty 到底是「按节点风险分级」还是「每次请求随机抽样」。
//
// 前一轮（cmd/probe5）拿到 28 个节点共 22 种不同 difficulty，看起来像有区分度。
// 但这有两个互斥解释：
//   A. 分级：difficulty 反映该节点被 OpenAI 风控打的分，同一节点多次请求应当稳定在同一个数；
//   B. 随机：difficulty 是每次 prepare 现抽的 PoW 难度参数，同一节点连续请求会变。
//
// 只有 A 成立，「difficulty 越小风险越高」才能用作生产里的分级依据。
//
// 本程序对每个节点连续请求 prepare 6 次（每次新 Cookie，模拟新会话），记录 difficulty 序列。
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
	"strconv"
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

// 每节点采样次数
const samples = 6

type prepareResp struct {
	Persona     string `json:"persona"`
	Proofofwork pow    `json:"proofofwork"`
}

type pow struct {
	Required   bool   `json:"required"`
	Difficulty string `json:"difficulty"`
}

func clipstr(s string, n int) string {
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
	fmt.Printf("可用节点 = %d\n每节点采样 %d 次（每次新 Cookie 模拟新会话）\n\n", len(live), samples)

	type nodeRes struct {
		name string
		loc  string
		vals []string
		errs []string
	}
	var results []nodeRes

	for _, e := range live {
		cli, err := proxyclient.New(e.RawConfig, nil)
		if err != nil {
			continue
		}
		nr := nodeRes{name: e.Name}
		for i := 0; i < samples; i++ {
			jar, _ := cookiejar.New(nil)
			hc := cli.HTTPClient(14*time.Second, 2)
			hc.Jar = jar

			// 每次新会话都要重新拿 Cookie
			func() {
				ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
				defer cancel()
				req, _ := http.NewRequestWithContext(ctx, "GET", "https://chatgpt.com/", nil)
				req.Header.Set("User-Agent", ua)
				req.Header.Set("Accept", "text/html")
				if resp, err := hc.Do(req); err == nil {
					_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 128*1024))
					_ = resp.Body.Close()
				}
			}()

			// 第一次采样顺带记录 traceLoc
			if i == 0 {
				ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
				req, _ := http.NewRequestWithContext(ctx, "GET", "https://chatgpt.com/cdn-cgi/trace", nil)
				req.Header.Set("User-Agent", ua)
				if resp, err := hc.Do(req); err == nil {
					b, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
					_ = resp.Body.Close()
					for _, line := range strings.Split(string(b), "\n") {
						if v, ok := strings.CutPrefix(strings.TrimSpace(line), "loc="); ok {
							nr.loc = v
						}
					}
				}
				cancel()
			}

			val, e2 := requestPrepare(hc)
			if e2 != nil {
				nr.errs = append(nr.errs, e2.Error())
				nr.vals = append(nr.vals, "ERR")
				continue
			}
			nr.vals = append(nr.vals, val)
		}
		cli.Close()
		results = append(results, nr)

		distinct := map[string]bool{}
		for _, v := range nr.vals {
			distinct[v] = true
		}
		fmt.Printf("  %-28s loc=%-3s 取值=%s  不同=%d/%d\n",
			nr.name, nr.loc, strings.Join(nr.vals, " "), len(distinct), len(nr.vals))
	}

	fmt.Println("\n=== 汇总 ===")
	stable, unstable, failed := 0, 0, 0
	var allVals []string
	minV, maxV := -1, -1
	for _, nr := range results {
		distinct := map[string]bool{}
		ok := 0
		for _, v := range nr.vals {
			if v == "ERR" {
				continue
			}
			ok++
			distinct[v] = true
			allVals = append(allVals, v)
			if n, err := strconv.ParseInt(v, 16, 64); err == nil {
				if minV < 0 || int(n) < minV {
					minV = int(n)
				}
				if int(n) > maxV {
					maxV = int(n)
				}
			}
		}
		if ok == 0 {
			failed++
			continue
		}
		if len(distinct) == 1 {
			stable++
		} else {
			unstable++
		}
	}
	fmt.Printf("  完全稳定的节点（多次请求同一值）= %d\n", stable)
	fmt.Printf("  取值会变的节点（多次请求不同值）= %d\n", unstable)
	fmt.Printf("  全部失败的节点 = %d\n", failed)

	// 全局分布
	cnt := map[string]int{}
	for _, v := range allVals {
		cnt[v]++
	}
	keys := make([]string, 0, len(cnt))
	for k := range cnt {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, _ := strconv.ParseInt(keys[i], 16, 64)
		b, _ := strconv.ParseInt(keys[j], 16, 64)
		return a < b
	})
	fmt.Printf("\n  全局 %d 次采样，%d 种取值；十进制范围 [%d, %d]\n", len(allVals), len(cnt), minV, maxV)
	for _, k := range keys {
		n, _ := strconv.ParseInt(k, 16, 64)
		fmt.Printf("      %s = %7d  n=%d\n", k, n, cnt[k])
	}

	// 判定建议
	fmt.Println("\n=== 判定 ===")
	if unstable > 0 {
		fmt.Printf("  %d 个节点在同一会话参数下给出过不同 difficulty → 该字段随请求变化，不能直接当节点风险分\n", unstable)
	} else {
		fmt.Println("  全部稳定 → difficulty 与节点绑定，可作为分级依据（需再看是否与地区/行为相关）")
	}
}

func requestPrepare(hc *http.Client) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	payload := `{"p":"gAAAAACZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"}`
	req, err := http.NewRequestWithContext(ctx, "POST",
		"https://chatgpt.com/backend-anon/sentinel/chat-requirements/prepare",
		bytes.NewBufferString(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Origin", "https://chatgpt.com")
	req.Header.Set("Referer", "https://chatgpt.com/")
	resp, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return "", err
	}
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("HTTP %d %s", resp.StatusCode, clipstr(string(b), 60))
	}
	var p prepareResp
	if err := json.Unmarshal(b, &p); err != nil {
		return "", fmt.Errorf("json: %v", err)
	}
	if p.Proofofwork.Difficulty == "" {
		return "", fmt.Errorf("no difficulty")
	}
	return p.Proofofwork.Difficulty, nil
}
