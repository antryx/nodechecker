package parser

// 文本编码自适应：订阅响应与本地节点文件不一定都是 UTF-8。
// Windows 记事本把文件存成「Unicode」会得到带 BOM 的 UTF-16 LE，存成「ANSI」在中文系统上是 GBK（GB18030 子集）。
// 这些内容若直接按 UTF-8 解析，会以「未能识别订阅内容格式」整体失败。
// 解析前统一在这里转成 UTF-8；合法 UTF-8 原样返回，对正常输入零影响。
//
// 不区分 Big5 等其他双字节编码：Big5 字节对几乎都是合法的 GB18030 码位，无法可靠判定。
// 节点结构（协议 / 服务器 / 端口 / 密码）全是 ASCII，因此即便编码判错也只有节点名可能乱码，节点本身仍可使用。

import (
	"bytes"
	"io"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/transform"
)

var (
	utf8BOM    = []byte{0xEF, 0xBB, 0xBF}
	utf16LEBOM = []byte{0xFF, 0xFE}
	utf16BEBOM = []byte{0xFE, 0xFF}
)

// utf16SampleBytes 无 BOM 时用于判断字节序的采样长度。
const utf16SampleBytes = 256

// decodeText 把文本内容统一转为 UTF-8 并去掉 BOM。
//
//  1. UTF-8 BOM：直接剥离；
//  2. UTF-16 BOM：按 BOM 字节序解码；
//  3. 无 BOM 但开头大量 NUL 字节落在奇数/偶数位置：视为无 BOM 的 UTF-16 LE/BE；
//  4. 合法 UTF-8：原样返回；
//  5. 否则按 GB18030 解码（覆盖 GBK / GB2312）；解码失败时返回原数据。
func decodeText(data []byte) []byte {
	if len(data) < 2 {
		return data
	}
	switch {
	case bytes.HasPrefix(data, utf8BOM):
		data = data[len(utf8BOM):]
	case bytes.HasPrefix(data, utf16LEBOM):
		return decodeUTF16(data[len(utf16LEBOM):], true)
	case bytes.HasPrefix(data, utf16BEBOM):
		return decodeUTF16(data[len(utf16BEBOM):], false)
	}
	if little, ok := guessUTF16Order(data); ok {
		if out := decodeUTF16(data, little); isPrintableText(out) {
			return out
		}
		return data
	}
	if utf8.Valid(data) {
		return data
	}
	return decodeGB18030(data)
}

// guessUTF16Order 在无 BOM 的情况下通过 NUL 字节密度猜测是否为 UTF-16 及其字节序：
// ASCII 字符在 UTF-16 里会伴随一个 0x00，LE 落在奇数下标、BE 落在偶数下标。
func guessUTF16Order(data []byte) (little, ok bool) {
	if len(data) < 4 {
		return false, false
	}
	sample := min(len(data), utf16SampleBytes)
	odd, even := 0, 0
	for i := 0; i < sample; i++ {
		if data[i] != 0 {
			continue
		}
		if i%2 == 1 {
			odd++
		} else {
			even++
		}
	}
	threshold := max(2, sample/8)
	switch {
	case odd >= threshold && odd >= even:
		return true, true
	case even >= threshold:
		return false, true
	}
	return false, false
}

// decodeUTF16 把 UTF-16 字节序列解码为 UTF-8；末尾不足两个字节的残片被丢弃。
func decodeUTF16(data []byte, little bool) []byte {
	units := make([]uint16, 0, len(data)/2)
	for i := 0; i+1 < len(data); i += 2 {
		if little {
			units = append(units, uint16(data[i])|uint16(data[i+1])<<8)
		} else {
			units = append(units, uint16(data[i])<<8|uint16(data[i+1]))
		}
	}
	return []byte(string(utf16.Decode(units)))
}

// decodeGB18030 把 GBK / GB18030 字节转为 UTF-8；解码失败时返回原数据。
func decodeGB18030(data []byte) []byte {
	if out := tryDecode(data, simplifiedchinese.GB18030.NewDecoder()); out != nil {
		return out
	}
	return data
}

func tryDecode(data []byte, decoder transform.Transformer) []byte {
	out, err := io.ReadAll(transform.NewReader(bytes.NewReader(data), decoder))
	if err != nil {
		return nil
	}
	return out
}
