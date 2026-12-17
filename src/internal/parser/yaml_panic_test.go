package parser

import (
	"errors"
	"testing"
)

type panicOnUnmarshalYAML struct{}

func (p *panicOnUnmarshalYAML) UnmarshalYAML([]byte) error {
	panic("boom")
}

// TestYAMLLibraryPanicIsContained 固化 fuzz 发现的真实崩溃：
// goccy/go-yaml 在解析 `proxies: !00` 这类畸形标签时会在
// ast.(*ArrayNodeIter).Len 里解引用 nil receiver 直接 panic。
// 订阅内容是不可信输入，一个畸形标签不能让整个进程崩掉。
func TestYAMLLibraryPanicIsContained(t *testing.T) {
	inputs := []string{
		"proxies: !00",
		"proxies: !0",
		"proxies:\n  - !00",
		"proxies: [!00]",
		"a: !!binary x",
		"proxies: &x",
	}
	for _, in := range inputs {
		// 不得 panic；报错或不报错都可以
		if _, err := ParseContentOrderPreserving([]byte(in), "fuzz", false, nil); err != nil {
			t.Logf("%q -> %v（可接受）", in, err)
		}
	}
}

// TestSafeYAMLUnmarshalReportsPanic 直接覆盖包装层：panic 必须变成 yamlPanicError。
func TestSafeYAMLUnmarshalReportsPanic(t *testing.T) {
	var boom panicOnUnmarshalYAML
	err := safeYAMLUnmarshal([]byte("key: val\n"), &boom)
	var pe *yamlPanicError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *yamlPanicError when unmarshaler panics, got %v", err)
	}
	var out struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := safeYAMLUnmarshal([]byte("proxies: !00"), &out); err != nil {
		t.Logf("wrap -> %v", err)
	}
	// 正常输入必须照常工作
	if err := safeYAMLUnmarshal([]byte("proxies:\n  - name: a\n    type: ss\n"), &out); err != nil {
		t.Fatalf("正常 YAML 解析失败: %v", err)
	}
	if len(out.Proxies) != 1 {
		t.Fatalf("解析结果异常: %+v", out.Proxies)
	}
}
