package unlock

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

func incompleteIPSourceHTTPStatus(code int) bool {
	// 4xx（包括 429）可视为明确的业务拒绝/无数据；5xx、408 和
	// 未知的服务端异常不能证明来源已完整响应。
	return code == http.StatusRequestTimeout || code >= 500
}

// isTransportAbortErr 判断错误是否使本次画像不完整。除本地连接关闭和取消外，
// 不完整的 HTTP body、连接重置和超时也必须计为中止：任何数据源残缺都不能被
// 后续节点当作完整画像复用。
func isTransportAbortErr(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, net.ErrClosed) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ETIMEDOUT) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	// Keep ctx in the signature at call sites: it documents that the error is
	// evaluated against the profile request's lifetime, not a sibling's context.
	_ = ctx
	return false
}

// ipapiCoolingDown 判断该出口 IP 是否仍处于 ip-api 限流冷却窗口内。
func ipapiCoolingDown(exitIP string) bool {
	return exitCooldownActive(&ipapiCooldowns, &ipapiCooldownsCount, exitIP)
}

// noteIPAPICooldown 按 ip-api 的 X-Ttl（窗口重置秒数）设置单出口冷却；缺省/异常值收敛到 5~60 秒。
func noteIPAPICooldown(exitIP string, ttlSec int) {
	noteExitCooldown(&ipapiCooldowns, &ipapiCooldownsCount, exitIP, ttlSec, 60)
}

func exitCooldownActive(m *sync.Map, count *atomic.Int64, exitIP string) bool {
	exitIP = normalizeIPCacheKey(exitIP)
	if exitIP == "" {
		return false
	}
	v, ok := m.Load(exitIP)
	if !ok {
		return false
	}
	until := v.(time.Time)
	if time.Now().Before(until) {
		return true
	}
	if m.CompareAndDelete(exitIP, until) {
		count.Add(-1)
	}
	return false
}

func noteExitCooldown(m *sync.Map, count *atomic.Int64, exitIP string, ttlSec, maxSec int) {
	exitIP = normalizeIPCacheKey(exitIP)
	if exitIP == "" {
		return
	}
	if ttlSec <= 0 {
		ttlSec = 30
	}
	if maxSec < 5 {
		maxSec = 60
	}
	ttlSec = min(max(ttlSec, 5), maxSec)
	now := time.Now()
	if _, exists := m.Load(exitIP); !exists && count.Load() >= maxIPCacheEntries {
		m.Range(func(k, v any) bool {
			if until, ok := v.(time.Time); ok && !now.Before(until) {
				if m.CompareAndDelete(k, v) {
					count.Add(-1)
				}
			}
			return true
		})
		if count.Load() >= maxIPCacheEntries {
			return
		}
	}
	if _, loaded := m.Swap(exitIP, now.Add(time.Duration(ttlSec)*time.Second)); !loaded {
		count.Add(1)
	}
}

func parseRetryAfterSec(h http.Header) int {
	if h == nil {
		return 0
	}
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return 0
	}
	if sec, err := strconv.Atoi(v); err == nil && sec > 0 {
		return sec
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			return int(d.Round(time.Second) / time.Second)
		}
	}
	return 0
}

// IP 画像的重试只针对瞬时传输错误；HTTP 429/503 等明确状态不重试，成功来源也不因其他源失败而重拉。
func isTransientIPError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, net.ErrClosed) || errors.Is(err, syscall.ECONNREFUSED) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ETIMEDOUT) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && (netErr.Timeout() || netErr.Temporary()) {
		return true
	}
	return false
}

func retryIPRequest(ctx context.Context, request func() (int, http.Header, []byte, string, bool, error)) (int, http.Header, []byte, string, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	retries, _ := ctx.Value(ipProfileRetryKey{}).(int)
	for attempt := 0; ; attempt++ {
		code, hdr, body, finalURL, truncated, err := request()
		if err == nil || code >= 300 || !isTransientIPError(err) || attempt >= retries || ctx.Err() != nil {
			return code, hdr, body, finalURL, truncated, err
		}
		timer := time.NewTimer(time.Duration(attempt+1) * 250 * time.Millisecond)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return code, hdr, body, finalURL, truncated, err
		}
	}
}

// doIPRequestRead 是仅用于 IP 画像的完整响应读取包装。通用解锁探测仍
// 使用 doRequestRead，避免 H-04 的缓存保护改变其他平台的响应语义。
func doIPRequestRead(ctx context.Context, client *http.Client, method, targetURL string, headers map[string]string, reqBody io.Reader, maxBytes int64) (int, []byte, string, error) {
	code, _, body, finalURL, err := doIPRequestReadHeaders(ctx, client, method, targetURL, headers, reqBody, maxBytes)
	return code, body, finalURL, err
}

func doIPRequestReadHeaders(ctx context.Context, client *http.Client, method, targetURL string, headers map[string]string, reqBody io.Reader, maxBytes int64) (int, http.Header, []byte, string, error) {
	code, hdr, body, finalURL, truncated, err := retryIPRequest(ctx, func() (int, http.Header, []byte, string, bool, error) {
		return doRequestReadHeadersTruncated(ctx, client, method, targetURL, headers, reqBody, maxBytes)
	})
	if err == nil && truncated {
		err = fmt.Errorf("response body exceeds %d bytes", maxBytes)
	}
	return code, hdr, body, finalURL, err
}

// fetchIPAPI 与 doIPRequestRead 类似，但额外返回响应头以读取 ip-api 官方限流配额 X-Rl / X-Ttl。
// 不显式设置 Accept-Encoding，让 http.Transport 自动协商并解压 gzip。
func fetchIPAPI(ctx context.Context, cli *http.Client, targetURL string) (int, http.Header, []byte, error) {
	code, hdr, body, _, _, err := retryIPRequest(ctx, func() (int, http.Header, []byte, string, bool, error) {
		code, hdr, body, err := fetchIPAPIOnce(ctx, cli, targetURL)
		return code, hdr, body, "", false, err
	})
	return code, hdr, body, err
}

func fetchIPAPIOnce(ctx context.Context, cli *http.Client, targetURL string) (int, http.Header, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("User-Agent", defaultDesktopUA)
	req.Header.Set("Accept", "application/json")
	resp, err := cli.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	const maxBodyBytes = 16 * 1024
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if readErr != nil {
		return resp.StatusCode, resp.Header, body, readErr
	}
	if len(body) > maxBodyBytes {
		return resp.StatusCode, resp.Header, body[:maxBodyBytes], fmt.Errorf("ip-api response exceeds %d bytes", maxBodyBytes)
	}
	return resp.StatusCode, resp.Header, body, nil
}
