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
		{tester.NodeReport{ErrorMsg: "认证失败（密码 / UUID 错误）"}, "认证失败"},
		{tester.NodeReport{ErrorMsg: "连接超时（可能端口被墙 / 节点不可达）"}, "超时"},
		{tester.NodeReport{ErrorMsg: "域名解析失败（DNS 无结果）"}, "DNS无结果"},
		{tester.NodeReport{ErrorMsg: "TLS/握手失败（证书或 SNI 不匹配）"}, "握手/TLS"},
		{tester.NodeReport{ErrorMsg: "连接被拒绝（服务端未监听该端口）"}, "连接拒绝"},
		{tester.NodeReport{ErrorMsg: "连接被重置（可能被中间设备阻断）"}, "连接重置"},
		{tester.NodeReport{ErrorMsg: "连接被对端提前关闭（协议或密码不匹配）"}, "提前关闭"},
		{tester.NodeReport{ErrorMsg: "QUIC 连接失败或超时"}, "超时"},
		{tester.NodeReport{ErrorMsg: "其他未知"}, "其他"},
	}
	for _, tc := range cases {
		if got := deadReasonBucket(tc.rep); got != tc.want {
			t.Errorf("deadReasonBucket(%+v) = %q, want %q", tc.rep, got, tc.want)
		}
	}
}
