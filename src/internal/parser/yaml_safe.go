package parser

import (
	"log/slog"

	"github.com/goccy/go-yaml"
)

// safeYAMLUnmarshal 包装 yaml.Unmarshal，把解析库内部 panic 转成普通 error。
//
// 为什么必须包：YAML 是外部输入，解析器面对的是完全不可信的订阅内容。
// 实测 goccy/go-yaml v1.19.2 在遇到 `proxies: !00` 这类畸形标签时，
// 会在 ast.(*ArrayNodeIter).Len 里解引用 nil receiver 直接 panic
// （触发输入已固化到 testdata/fuzz/FuzzParseContentOrderPreserving/）。
// 一个畸形订阅就能让整个进程崩掉，且主 goroutine 的 defer 不会执行，
// 连 panic.txt / failed-nodes.log 都写不下来。
//
// 语义保持与 yaml.Unmarshal 一致：成功返回 nil，失败返回可判断的 error。
func safeYAMLUnmarshal(data []byte, out any, opts ...yaml.DecodeOption) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			slog.Debug("YAML 解析库内部 panic，已降级为解析失败", "panic", recovered)
			err = &yamlPanicError{}
		}
	}()
	return yaml.UnmarshalWithOptions(data, out, opts...)
}

// yamlPanicError 表示「解析库自身崩了」而不是「内容不是合法 YAML」。
// 单独成型便于上层区分：前者应跳过该段，后者可以继续尝试行级解析。
type yamlPanicError struct{}

func (e *yamlPanicError) Error() string {
	return "YAML 解析器内部异常（已跳过该段）"
}
