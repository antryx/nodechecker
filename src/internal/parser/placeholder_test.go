package parser

import "testing"

func TestIsPlaceholderNodeRealCases(t *testing.T) {
	// 来自真实订阅的信息行
	placeholders := []string{
		"剩余流量：72.04 GB",
		"距离下次重置剩余：1 天",
		"套餐到期：2026-12-01",
		"苏菲家宽官网地址：sufe.us/ai.sufe.pro",
		"联通移动用中转，全红更新订阅",
		"官网地址防失联发布页：sufe.uk",
		"订阅地址：https://example.com/sub",
		"加群 https://t.me/example",
		"客服邮箱 support@example.com",
	}
	for _, name := range placeholders {
		if !IsPlaceholderNode(name) {
			t.Errorf("%q 应判定为信息行", name)
		}
	}
}

func TestIsPlaceholderNodeRealNodes(t *testing.T) {
	// 真实节点：不得被误判，否则会被跳过测速
	realNodes := []string{
		"【6x】透传专线|美国一🇺🇸",
		"【3x】中转|香港BGP🇭🇰",
		"cf加速|日本樱花",
		"新加坡01🇸🇬",
		"",
		"   ",
		// 含提示词但同时带线路/地区标记 → 真实节点
		"官网专线|香港",
		"日本官网线路 03",
		"订阅地址专线-美国",
		"剩余流量查询节点|新加坡",
	}
	for _, name := range realNodes {
		if IsPlaceholderNode(name) {
			t.Errorf("%q 不应判定为信息行", name)
		}
	}
}

func TestIsPlaceholderNodeHitsAllHintsWithoutRegion(t *testing.T) {
	// 每个提示词单独出现时都应命中（不依赖具体机场文案）
	for _, name := range []string{"剩余流量", "套餐到期", "发布页", "防失联", "更新订阅", "邀请码"} {
		if !IsPlaceholderNode(name) {
			t.Errorf("提示词 %q 未被识别", name)
		}
	}
}
