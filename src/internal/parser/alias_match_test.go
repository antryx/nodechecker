package parser

import "testing"

func TestAliasForSubscriptionIgnoresCaseAndSpaces(t *testing.T) {
	names := map[string]string{
		"https://Sub.Example.com/link?token=abc": "机场A",
	}
	for _, key := range []string{
		"https://Sub.Example.com/link?token=abc",      // 原文精确匹配
		"  https://sub.example.com/link?token=abc  ",  // 大小写 + 首尾空白不一致
	} {
		if got, ok := AliasFor(names, key); !ok || got != "机场A" {
			t.Fatalf("AliasFor(%q) = %q,%v; want 机场A", key, got, ok)
		}
	}
	// 路径里的 token 不同就不是同一条订阅，不能复用别名
	if _, ok := AliasFor(names, "https://sub.example.com/link?token=xyz"); ok {
		t.Fatal("different token must not match the alias")
	}
}

func TestAliasForPathOnlyTrimsSpaces(t *testing.T) {
	names := map[string]string{" dead.txt ": "自建"}
	if got, ok := AliasForPath(names, "dead.txt"); !ok || got != "自建" {
		t.Fatalf("AliasForPath = %q,%v; want 自建", got, ok)
	}
	// 类 Unix 系统上大小写不同就是不同文件，不能套用别名
	if _, ok := AliasForPath(map[string]string{"DEAD.TXT": "自建"}, "dead.txt"); ok {
		t.Fatal("case-insensitive file match would alias the wrong file")
	}
}
