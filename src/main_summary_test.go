package main

import (
	"testing"

	"github.com/antryx/nodechecker/internal/tester"
)

func TestDeadReasonBucket(t *testing.T) {
	cases := []struct {
		rep  tester.NodeReport
		want string
	}{
		{tester.NodeReport{FailureKind: "parse"}, "解析失败"},
		{tester.NodeReport{FailureKind: "budget"}, "预算耗尽"},
		{tester.NodeReport{FailureKind: "cancelled"}, "已取消"},
		{tester.NodeReport{FailureKind: "network", FailureReason: tester.ReasonAuth, ErrorMsg: "认证失败（密码 / UUID 错误）"}, "认证失败"},
		{tester.NodeReport{FailureKind: "network", FailureReason: tester.ReasonTimeout, ErrorMsg: "连接超时（可能端口被墙 / 节点不可达）"}, "超时"},
		{tester.NodeReport{FailureKind: "network", FailureReason: tester.ReasonDNS, ErrorMsg: "域名解析失败（DNS 无结果）"}, "DNS无结果"},
		{tester.NodeReport{FailureKind: "network", FailureReason: tester.ReasonTLS, ErrorMsg: "TLS/握手失败（证书或 SNI 不匹配）"}, "握手/TLS"},
		{tester.NodeReport{FailureKind: "network", FailureReason: tester.ReasonRefused, ErrorMsg: "连接被拒绝（服务端未监听该端口）"}, "连接拒绝"},
		{tester.NodeReport{FailureKind: "network", FailureReason: tester.ReasonReset, ErrorMsg: "连接被重置（可能被中间设备阻断）"}, "连接重置"},
		{tester.NodeReport{FailureKind: "network", FailureReason: tester.ReasonClosed, ErrorMsg: "连接被对端提前关闭（协议或密码不匹配）"}, "提前关闭"},
		// 旧实现按 contains("超时") 先命中，把 QUIC 归成「超时」，QUIC 分支永远不可达。
		{tester.NodeReport{FailureKind: "network", FailureReason: tester.ReasonQUIC, ErrorMsg: "QUIC 连接失败或超时（可能 UDP 被阻断）"}, "QUIC失败"},
		{tester.NodeReport{FailureKind: "network", FailureReason: tester.ReasonIPv6Disabled, ErrorMsg: "IPv6 入口但 network.enable_ipv6=false，无法测试"}, "IPv6禁用"},
		{tester.NodeReport{FailureKind: "network", FailureReason: tester.ReasonOther, ErrorMsg: "请求失败: ws closed: 1000"}, "其他"},
		{tester.NodeReport{ErrorMsg: "其他未知"}, "其他"},
		{tester.NodeReport{FailureKind: "network", ErrorMsg: "连不上（未归类）"}, "其他"},
	}
	for _, tc := range cases {
		if got := deadReasonBucket(tc.rep); got != tc.want {
			t.Errorf("deadReasonBucket(%+v) = %q, want %q", tc.rep, got, tc.want)
		}
	}
}
