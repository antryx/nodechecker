// Command subconvert 把订阅链接解析为 Clash/Mihomo YAML：
// 每个来源一个 all.yaml（全部节点），并为每个节点生成一个只含该节点的
// 单节点 YAML（node-001.yaml 等），以及一份 index.json 索引。
// 供研究/对比工作流把节点逐个喂给单出口检测工具使用；输出含节点凭据，
// 不应提交到仓库或公开分享。
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/parser"

	"gopkg.in/yaml.v3"
)

type nodeIndex struct {
	Seq        int    `json:"seq"` // 来源内序号，从 1 开始
	Name       string `json:"name"`
	Type       string `json:"type"`
	Server     string `json:"server"`
	ParseError string `json:"parse_error,omitempty"`
	File       string `json:"file,omitempty"`
}

type sourceIndex struct {
	Source string      `json:"source"`
	Alias  string      `json:"alias"`
	Count  int         `json:"count"`
	Err    string      `json:"err,omitempty"`
	Nodes  []nodeIndex `json:"nodes"`
}

var slugRe = regexp.MustCompile(`[^a-zA-Z0-9]+`)

// slugify 把来源别名/URL 变成安全的目录名。
func slugify(s string) string {
	s = slugRe.ReplaceAllString(strings.TrimSpace(s), "-")
	s = strings.Trim(s, "-")
	if s == "" {
		return "source"
	}
	if len(s) > 48 {
		s = s[:48]
	}
	return s
}

// dedupeNames 返回与原列表一一对应、重名时追加 #序号 的名称列表（仅用于
// all.yaml，避免 Mihomo 因重名拒绝配置；单节点文件仍用原名）。
func dedupeNames(names []string) []string {
	seen := make(map[string]int, len(names))
	out := make([]string, len(names))
	for i, n := range names {
		seen[n]++
		if seen[n] == 1 {
			out[i] = n
		} else {
			out[i] = fmt.Sprintf("%s#%d", n, seen[n])
		}
	}
	return out
}

func marshalYAML(v any) ([]byte, error) {
	var b strings.Builder
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return []byte(b.String()), nil
}

func clashConfig(proxies []map[string]any, proxyNames []string) map[string]any {
	group := map[string]any{
		"name":    "PROXY",
		"type":    "select",
		"proxies": proxyNames,
	}
	return map[string]any{
		"mixed-port": 7890,
		"allow-lan":  false,
		"mode":       "rule",
		"log-level":  "warning",
		"proxies":    proxies,
		"proxy-groups": []map[string]any{
			group,
		},
		"rules": []string{"MATCH,PROXY"},
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("subconvert", flag.ContinueOnError)
	var subsCSV, outDir string
	fs.StringVar(&subsCSV, "u", "", "订阅链接，多个用英文逗号分隔")
	fs.StringVar(&outDir, "o", "converted", "输出目录")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(subsCSV) == "" {
		return fmt.Errorf("缺少 -u 订阅链接")
	}
	subs := []string{}
	aliases := map[string]string{}
	for _, part := range strings.Split(subsCSV, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		subs = append(subs, part)
		// 约定别名：URL 中 #片段用作别名（如 .../sub#v2rayfree），
		// 但片段也可能是订阅本身的锚点；仅当片段为纯单词时用作别名，
		// 其余用 URL 域名推导。调用方也可以在 -u 中不带片段。
		if idx := strings.LastIndex(part, "#"); idx > 0 {
			frag := part[idx+1:]
			if frag != "" && !strings.ContainsAny(frag, "/?&= ") {
				aliases[part] = frag
			}
		}
	}
	if len(subs) == 0 {
		return fmt.Errorf("没有有效的订阅链接")
	}

	cfg := config.InputsConfig{
		Subscriptions:   subs,
		SubUserAgent:    config.DefaultSubUserAgent,
		SubTimeoutSec:   30,
		ExpandProviders: true,
		SourceNames:     aliases,
	}
	groups, _ := parser.ParseSources(cfg)

	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return err
	}
	summary := make([]sourceIndex, 0, len(groups))
	for _, g := range groups {
		alias := g.Alias
		if alias == "" {
			alias = slugify(g.Source)
		}
		dirName := slugify(alias)
		dir := filepath.Join(outDir, dirName)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		si := sourceIndex{Source: g.Source, Alias: alias, Count: len(g.Entries), Err: g.Err}

		names := make([]string, len(g.Entries))
		for i, e := range g.Entries {
			names[i] = e.Name
		}
		unique := dedupeNames(names)

		// all.yaml：全部可构建节点（重名已消歧）
		var allProxies []map[string]any
		var allNames []string
		for i, e := range g.Entries {
			if e.ParseError != "" || len(e.RawConfig) == 0 {
				continue
			}
			p := cloneProxy(e.RawConfig)
			p["name"] = unique[i]
			allProxies = append(allProxies, p)
			allNames = append(allNames, unique[i])
		}
		if allProxies == nil {
			allProxies = []map[string]any{}
			allNames = []string{"DIRECT"}
		}
		if data, err := marshalYAML(clashConfig(allProxies, allNames)); err == nil {
			_ = os.WriteFile(filepath.Join(dir, "all.yaml"), data, 0o600)
		} else {
			fmt.Fprintf(os.Stderr, "all.yaml 写入失败 %s: %v\n", alias, err)
		}

		for i, e := range g.Entries {
			ni := nodeIndex{Seq: i + 1, Name: e.Name, Type: e.Type, Server: e.Server, ParseError: e.ParseError}
			if e.ParseError == "" && len(e.RawConfig) > 0 {
				fname := fmt.Sprintf("node-%03d.yaml", i+1)
				ni.File = fname
				p := cloneProxy(e.RawConfig)
				data, err := marshalYAML(clashConfig([]map[string]any{p}, []string{e.Name}))
				if err != nil {
					ni.ParseError = err.Error()
				} else if err := os.WriteFile(filepath.Join(dir, fname), data, 0o600); err != nil {
					ni.ParseError = err.Error()
				}
			}
			si.Nodes = append(si.Nodes, ni)
		}
		if si.Nodes == nil {
			si.Nodes = []nodeIndex{}
		}
		summary = append(summary, si)
		fmt.Printf("%s: %d nodes (err=%q)\n", alias, si.Count, si.Err)
	}

	out, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(outDir, "index.json"), append(out, '\n'), 0o600)
}

func cloneProxy(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
