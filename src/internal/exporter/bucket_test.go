package exporter

import (
	"strings"
	"testing"

	"github.com/antryx/nodechecker/internal/parser"
)

func TestDeriveSourceBucket(t *testing.T) {
	for _, tc := range []struct {
		name  string
		group parser.SourceGroup
		want  string
	}{
		{
			name:  "GitHub raw 单文件：域名 + 账号 + 文件名",
			group: parser.SourceGroup{Kind: "subscription", Source: "https://raw.githubusercontent.com/shaoyouvip/free/refs/heads/main/all.yaml"},
			want:  "raw.githubusercontent.com_shaoyouvip_free_all",
		},
		{
			name:  "GitHub raw 同账号同仓库：靠路径末尾那一段区分",
			group: parser.SourceGroup{Kind: "subscription", Source: "https://raw.githubusercontent.com/Barabama/FreeNodes/refs/heads/main/nodes/cfmem.yaml"},
			want:  "raw.githubusercontent.com_Barabama_FreeNodes_cfmem",
		},
		{
			name:  "通用段全部跳过：域名 + 哈希",
			group: parser.SourceGroup{Kind: "subscription", Source: "https://jichangx.example/api/v1/client/subscribe?token=abc"},
			want:  "jichangx.example_" + shortHash("https://jichangx.example/api/v1/client/subscribe?token=abc"),
		},
		{
			name:  "像令牌的路径段不进目录名",
			group: parser.SourceGroup{Kind: "subscription", Source: "https://sub.example.com/link/AbCdEf123456789012345"},
			want:  "sub.example.com_" + shortHash("https://sub.example.com/link/AbCdEf123456789012345"),
		},
		{
			name:  "别名优先，且经脱敏与清理",
			group: parser.SourceGroup{Kind: "subscription", Source: "https://a.example/x", Alias: "我的 机场/A"},
			want:  "我的_机场_A",
		},
		{
			name:  "本地文件用文件名",
			group: parser.SourceGroup{Kind: "file", Source: "/path/to/nodes.txt"},
			want:  "nodes.txt",
		},
		{
			name:  "手动节点固定名",
			group: parser.SourceGroup{Kind: "manual", Source: "secret"},
			want:  "手动节点",
		},
		{
			name:  "无法解析出的主机名退化为前缀 + 哈希",
			group: parser.SourceGroup{Kind: "subscription", Source: "not-a-valid-url"},
			want:  "subscription_" + shortHash("not-a-valid-url"),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := DeriveSourceBucket(tc.group)
			if got != tc.want {
				t.Fatalf("got %q want %q", got, tc.want)
			}
			// 凭据、令牌与账号密码绝不能进目录名（目录会被打包分享）。
			lower := strings.ToLower(got)
			for _, bad := range []string{"token", "secret", "abcdef123456789012345", "user:pass"} {
				if strings.Contains(lower, bad) {
					t.Fatalf("bucket %q must not contain %q", got, bad)
				}
			}
		})
	}
}

// TestDeriveSourceBucketDoesNotDrift 固定「删掉一条订阅后，剩下那条的桶名不变」这个性质：
// 这正是「撞名才加后缀」的做法满足不了、而纯函数推导能保证的。
func TestDeriveSourceBucketDoesNotDrift(t *testing.T) {
	a := parser.SourceGroup{Kind: "subscription", Source: "https://raw.githubusercontent.com/Barabama/FreeNodes/refs/heads/main/nodes/cfmem.yaml"}
	b := parser.SourceGroup{Kind: "subscription", Source: "https://raw.githubusercontent.com/Barabama/FreeNodes/refs/heads/main/nodes/jichangx.txt"}

	alone := DeriveSourceBuckets([]parser.SourceGroup{a})
	together := DeriveSourceBuckets([]parser.SourceGroup{a, b})
	if alone[0] != together[0] {
		t.Fatalf("bucket drifted after adding another source: %q vs %q", alone[0], together[0])
	}
	if DeriveSourceBuckets([]parser.SourceGroup{a})[0] != alone[0] {
		t.Fatalf("bucket not stable across calls: %q", alone[0])
	}
	if together[0] == together[1] {
		t.Fatalf("two sources share one bucket: %q", together[0])
	}
}

func TestDeriveSourceBucketsDeduplicatesIdenticalSource(t *testing.T) {
	g := parser.SourceGroup{Kind: "subscription", Source: "https://example.com/a"}
	got := DeriveSourceBuckets([]parser.SourceGroup{g, g, g})
	if len(got) != 3 {
		t.Fatalf("unexpected buckets: %v", got)
	}
	seen := map[string]bool{}
	for _, name := range got {
		if seen[strings.ToLower(name)] {
			t.Fatalf("duplicate bucket %q in %v", name, got)
		}
		seen[strings.ToLower(name)] = true
	}
}
