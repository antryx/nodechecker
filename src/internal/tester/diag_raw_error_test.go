package tester

import (
	"strings"
	"testing"
)

// 诊断链路要能区分「译文相同但真因不同」的失败，因此 -debug 下要把原始错误一并写进阶段明细；
// 非 debug 时 rawErr 为空，控制台与 CSV 的中文文案不受影响。
func TestStage1DetailKeepsRawError(t *testing.T) {
	cases := []struct {
		name     string
		rep      NodeReport
		wantHas  []string
		wantMiss []string
	}{
		{
			name:    "非 debug：只有中文译文",
			rep:     NodeReport{ErrorMsg: "连接超时（可能端口被墙 / 节点不可达）"},
			wantHas: []string{"连接超时（可能端口被墙 / 节点不可达）"},
			wantMiss: []string{
				"原始错误",
			},
		},
		{
			name:    "debug：译文 + 原始错误",
			rep:     NodeReport{ErrorMsg: "连接超时（可能端口被墙 / 节点不可达）", rawErr: "dial tcp 1.2.3.4:443: i/o timeout"},
			wantHas: []string{"连接超时（可能端口被墙 / 节点不可达）", "原始错误 dial tcp 1.2.3.4:443: i/o timeout"},
		},
		{
			name:    "debug 且无译文：只显示原始错误",
			rep:     NodeReport{rawErr: "dial tcp: lookup example.invalid: no such host"},
			wantHas: []string{"原始错误 dial tcp: lookup example.invalid: no such host"},
			wantMiss: []string{
				"｜原始错误",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep := tc.rep
			got := stage1Detail(&rep)
			for _, want := range tc.wantHas {
				if !strings.Contains(got, want) {
					t.Fatalf("stage1Detail 缺少 %q，实际: %q", want, got)
				}
			}
			for _, miss := range tc.wantMiss {
				if strings.Contains(got, miss) {
					t.Fatalf("stage1Detail 不应包含 %q，实际: %q", miss, got)
				}
			}
		})
	}
}
