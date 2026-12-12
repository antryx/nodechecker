package parser

import (
	"strings"
	"testing"
)

// FuzzJSONStructuredInputs 压结构化解析路径（JSON/YAML 混入、单行 outbound、数组元素等）。
// 订阅与本地文件是完全不可信输入，任何第三方解析器崩溃都应被收住而不是带崩进程。
// 语料偏向「看起来像配置」的畸形输入，比纯随机字节更容易打到深层分支。
func FuzzJSONStructuredInputs(f *testing.F) {
	seeds := []string{
		`{"outbounds":[{"protocol":"vless","settings":{}}]}`,
		`{"outbounds":"not-an-array"}`,
		`{"servers":[{"server":"1.2.3.4","server_port":1,"method":"aes-256-gcm","password":"x"}]}`,
		`{"vless":[{"server":"1.2.3.4","port":1}]}`,
		`{"proxies":[null,null]}`,
		`{"proxies":[{"type":"ss","server":"1.2.3.4","port":1},null]}`,
		`{"endpoints":[{"type":"wireguard","peers":[]}]}`,
		`[{"type":"ss"},null,"str",123]`,
		`proxies: !00`,
		`{"a":` + strings.Repeat("[", 200),
		`{"a":` + strings.Repeat(`{"b":`, 100),
		`{"proxies":{"not":"a list"}}`,
		`{"type":"ss","server":null,"port":null}`,
		`{"protocol":null}`,
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		// 不得 panic。返回错误、返回零条都属于可接受结果。
		_, _ = ParseContentOrderPreserving(data, "fuzz-json", false, nil)
	})
}
