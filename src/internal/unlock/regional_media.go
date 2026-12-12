package unlock

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

func init() {
	// ================= 大陆 / 港 / 澳 / 台 区域流媒体 =================
	Register(PlatformDef{ID: "bilibili_hkmctw", ColumnName: "B站港澳台", Category: "CN/HK/TW", Detect: detectBilibiliHKMCTW})
	Register(PlatformDef{ID: "bilibili_tw", ColumnName: "B站台湾", Category: "CN/HK/TW", Detect: detectBilibiliTW})
}

type regionalResponseError struct {
	reason  string
	message string
}

func (e *regionalResponseError) Error() string { return e.message }

func regionalError(err error) Result {
	var response *regionalResponseError
	if errors.As(err, &response) {
		return Result{Status: StatusError, Reason: response.reason, Err: err}
	}
	return fmtErr(err)
}

// regionalRequest 把泛化的 HTTP 错误或挑战页视为「证据不足」，
// 是否构成地区限制由各检测器随后的地区专属证据判断。
func regionalRequest(ctx context.Context, client *http.Client, method, targetURL string, headers map[string]string, body io.Reader, maxBytes int64) (int, []byte, string, error) {
	code, data, finalURL, err := doRequestRead(ctx, client, method, targetURL, headers, body, maxBytes)
	if err != nil {
		return code, data, finalURL, err
	}
	lower := strings.ToLower(string(data))
	if strings.Contains(lower, "cf_chl_") || strings.Contains(lower, "just a moment") {
		return code, nil, finalURL, &regionalResponseError{"challenge", fmt.Sprintf("地区媒体接口 HTTP %d 验证页，无法确认可用性", code)}
	}
	if code >= 400 {
		reason := "http_error"
		if code == http.StatusForbidden {
			reason = "forbidden_ambiguous"
		}
		if code == http.StatusTooManyRequests {
			reason = "rate_limited"
		}
		return code, nil, finalURL, &regionalResponseError{reason, fmt.Sprintf("地区媒体接口 HTTP %d，无法确认可用性", code)}
	}
	return code, data, finalURL, nil
}

// B站港澳台 / B站台湾实现见 media_bilibili.go（多季动态分集 + SSR/AreaLimitPanel + 匿名整集/试看区分）。
