package parser

import (
	"bytes"
)

// looksStructured 快速判断数据是否「有可能」被 YAML/JSON 解析为 map 或 list。
//
// 订阅内容大多是 base64 / 逐行链接 / ip:port 列表 / 网页，它们要么被 YAML 当作单个标量字符串，
// 要么直接报错，最终都要落到行级解析器，但 yaml.Unmarshal 仍会为它们白白构建一遍完整 AST
// （实测 5MB 文本约 100~230ms、100~150MB 峰值）。
//
// 一份 YAML/JSON 文档要解析成 map 或 list，至少需要满足以下之一（忽略注释行）：
//   - 首个有效字符是 '{' 或 '['（flow 映射 / 序列，含紧凑 JSON）
//   - 存在以 "- " 开头的行（block 序列）
//   - 存在 "key:" 形式：冒号后紧跟空白或行尾（block 映射）
//
// 一个都不满足时，yaml.Unmarshal 的结果只可能是标量或错误，可以直接跳过。
// 该判断偏保守：误判为「有结构」只会退回到原来的慢路径，不会丢数据。
func looksStructured(data []byte) bool {
	first := true
	for len(data) > 0 {
		var line []byte
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			line, data = data[:i], data[i+1:]
		} else {
			line, data = data, nil
		}

		// 去掉行首空白与 UTF-8 BOM
		line = bytes.TrimLeft(line, " \t\r\xEF\xBB\xBF")
		if len(line) == 0 || line[0] == '#' {
			continue
		}

		if first {
			// Skip YAML document markers/directives so a following compact JSON/flow
			// object or array is still recognized as structured.
			if bytes.HasPrefix(line, []byte("%YAML")) || bytes.HasPrefix(line, []byte("%TAG")) {
				continue
			}
			if bytes.HasPrefix(line, []byte("---")) &&
				(len(line) == 3 || line[3] == ' ' || line[3] == '\t' || line[3] == '\r') {
				line = bytes.TrimLeft(line[3:], " \t\r")
				if len(line) == 0 || line[0] == '#' {
					continue
				}
			}
			first = false
			if line[0] == '{' || line[0] == '[' {
				return true
			}
		}
		if line[0] == '-' && (len(line) == 1 || line[1] == ' ' || line[1] == '\t' || line[1] == '\r') {
			return true
		}
		for rest := line; ; {
			i := bytes.IndexByte(rest, ':')
			if i < 0 {
				break
			}
			if i+1 == len(rest) || rest[i+1] == ' ' || rest[i+1] == '\t' || rest[i+1] == '\r' {
				return true
			}
			rest = rest[i+1:]
		}
	}
	return false
}
