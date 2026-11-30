package parser

import "strings"

// placeholderHints 机场/订阅站常把通知写进订阅里，伪装成节点条目：
//
//	剩余流量：72.04 GB
//	套餐到期：2026-12-01
//	距离下次重置剩余：1 天
//	官网地址防失联发布页：sufe.uk
//
// 这些条目走同一条代理路径，测速会白烧 20MB 流量与 30 次延迟采样。
// 识别只用于「跳过测速」，不会丢弃行 —— 严格 1:1 约定不变。
var placeholderHints = []string{
	"剩余流量", "流量重置", "距离下次", "套餐到期", "到期时间", "过期时间",
	"官网地址", "发布页", "防失联", "更新订阅", "订阅地址", "订阅链接",
	"邀请码", "加群", "客服", "续费", "购买套餐", "试用期",
}

// lineHints 真实节点名几乎总带线路标记。命中这些词时按真实节点处理，
// 避免把「香港官网专线」这类误判。注意这里刻意不放「GB」「倍」等流量/倍率词，
// 否则「剩余流量：72.04 GB」会被当成真实节点。
var lineHints = []string{
	"专线", "中转", "直连", "隧道", "节点", "入口", "家宽", "原生", "落地", "倍率",
}

// instructionalHints 是「操作指令」类文案，出现即基本可以确定是通知而不是节点名。
// 优先级高于 lineHints：机场常写「联通移动用中转，全红更新订阅」这种既含线路词
// 又是通知的句子。
var instructionalHints = []string{
	"更新订阅", "订阅地址", "订阅链接", "发布页", "防失联", "官网地址",
	"邀请码", "加群", "客服",
}

// regionHints 只收录中文地区名：两位字母缩写（US/HK…）与「GB」等流量单位、
// 「客服」等文本会互相误伤，因此不用缩写做判定。
var regionHints = []string{
	"香港", "台湾", "澳门", "日本", "大阪", "东京", "新加坡", "美国", "洛杉矶", "圣何塞",
	"韩国", "首尔", "德国", "法兰克福", "英国", "伦敦", "法国", "荷兰", "俄罗斯",
	"加拿大", "澳大利亚", "悉尼", "印度", "菲律宾", "越南", "泰国", "马来西亚",
	"土耳其", "巴西", "阿根廷", "迪拜", "阿联酋", "以色列", "瑞士", "瑞典", "芬兰",
	"波兰", "意大利", "西班牙", "爱尔兰", "挪威", "丹麦", "奥地利", "葡萄牙", "希腊",
	"捷克", "乌克兰",
}

// IsPlaceholderNode 判断某个节点名是否为订阅里的「信息行」而非真实节点。
// 保守策略：必须「命中通知类关键词」且「不含任何线路/地区标记」才判定为信息行，
// 宁可漏判也不误判 —— 误判会让真实节点被跳过测速。
func IsPlaceholderNode(name string) bool {
	n := strings.TrimSpace(name)
	if n == "" {
		return false
	}

	hit := false
	for _, h := range placeholderHints {
		if strings.Contains(n, h) {
			hit = true
			break
		}
	}
	if !hit {
		return false
	}

	// 地区名是最硬的证据：带地区的几乎都是真实节点
	for _, r := range regionHints {
		if strings.Contains(n, r) {
			return false
		}
	}
	for _, h := range instructionalHints {
		if strings.Contains(n, h) {
			return true
		}
	}
	for _, h := range lineHints {
		if strings.Contains(n, h) {
			return false
		}
	}
	return true
}
