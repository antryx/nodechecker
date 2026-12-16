package unlock

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"

	utls "github.com/metacubex/utls"
	"golang.org/x/net/http2"
)

var errNotH2 = errors.New("utls: server did not negotiate h2")

type utlsStdConn struct {
	*utls.UConn
}

func (c *utlsStdConn) ConnectionState() tls.ConnectionState {
	st := c.UConn.ConnectionState()
	return tls.ConnectionState{
		Version:            st.Version,
		HandshakeComplete:  st.HandshakeComplete,
		CipherSuite:        st.CipherSuite,
		NegotiatedProtocol: st.NegotiatedProtocol,
		ServerName:         st.ServerName,
	}
}

// browserRoundTripper 使用 Chrome uTLS 指纹建立代理出站 TLS 连接，
// 并按 ALPN 协商结果分发至 HTTP/2 或 HTTP/1.1 传输层，规避严格 TLS 指纹风控。
type browserRoundTripper struct {
	base         *http.Transport
	h2Transports sync.Map // key: addr -> *http2.Transport
}

func newBrowserRoundTripper(base *http.Transport) *browserRoundTripper {
	return &browserRoundTripper{base: base}
}

func (rt *browserRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || !strings.EqualFold(req.URL.Scheme, "https") {
		return rt.base.RoundTrip(req)
	}
	host := req.URL.Hostname()
	port := req.URL.Port()
	if port == "" {
		port = "443"
	}
	addr := net.JoinHostPort(host, port)

	if cached, ok := rt.h2Transports.Load(addr); ok {
		h2Tr := cached.(*http2.Transport)
		resp, err := h2Tr.RoundTrip(req)
		if err == nil || !errors.Is(err, errNotH2) {
			return resp, err
		}
		rt.h2Transports.CompareAndDelete(addr, h2Tr)
	}

	conn, proto, err := rt.dialUTLS(req.Context(), addr, host)
	if err != nil {
		return nil, err
	}

	if proto == "h2" {
		var mu sync.Mutex
		pending := conn
		h2Tr := &http2.Transport{
			DisableCompression: true,
			DialTLSContext: func(dctx context.Context, network, daddr string, _ *tls.Config) (net.Conn, error) {
				mu.Lock()
				c := pending
				pending = nil
				mu.Unlock()
				if c != nil {
					return c, nil
				}
				nc, p, err := rt.dialUTLS(dctx, daddr, host)
				if err != nil {
					return nil, err
				}
				if p != "h2" {
					_ = nc.Close()
					return nil, errNotH2
				}
				return nc, nil
			},
		}
		if actual, loaded := rt.h2Transports.LoadOrStore(addr, h2Tr); loaded {
			_ = conn.Close()
			h2Tr = actual.(*http2.Transport)
		}
		resp, err := h2Tr.RoundTrip(req)
		if err != nil {
			mu.Lock()
			if pending != nil {
				_ = pending.Close()
				pending = nil
			}
			mu.Unlock()
		}
		if errors.Is(err, errNotH2) {
			rt.h2Transports.CompareAndDelete(addr, h2Tr)
			return rt.roundTripH1(req, addr, host, nil)
		}
		return resp, err
	}

	return rt.roundTripH1(req, addr, host, conn)
}

func (rt *browserRoundTripper) roundTripH1(req *http.Request, addr, host string, preConn net.Conn) (*http.Response, error) {
	var mu sync.Mutex
	pending := preConn

	protos := new(http.Protocols)
	protos.SetHTTP1(true)

	h1Tr := &http.Transport{
		DisableCompression:    true,
		DisableKeepAlives:     true,
		Protocols:             protos,
		TLSNextProto:          make(map[string]func(string, *tls.Conn) http.RoundTripper),
		ResponseHeaderTimeout: rt.base.ResponseHeaderTimeout,
		DialTLSContext: func(dctx context.Context, network, daddr string) (net.Conn, error) {
			mu.Lock()
			c := pending
			pending = nil
			mu.Unlock()
			if c != nil {
				return c, nil
			}
			nc, _, err := rt.dialUTLS(dctx, daddr, host)
			return nc, err
		},
	}
	defer h1Tr.CloseIdleConnections()
	resp, err := h1Tr.RoundTrip(req)
	if err != nil {
		mu.Lock()
		c := pending
		pending = nil
		mu.Unlock()
		if c != nil {
			_ = c.Close()
		}
	}
	return resp, err
}

func (rt *browserRoundTripper) dialUTLS(ctx context.Context, addr, host string) (net.Conn, string, error) {
	rawConn, err := rt.base.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, "", err
	}
	// 显式锁定版本，避免依赖升级时 HelloChrome_Auto 漂移导致 TLS 指纹与请求头不一致。
	// 升级时需同步更新 registry.go defaultDesktopUA、core_ai.go Sec-Ch-Ua 及 media_disney.go browserVersion。
	uConn := utls.UClient(rawConn, &utls.Config{ServerName: host}, utls.HelloChrome_133)
	if err := uConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, "", err
	}
	st := uConn.ConnectionState()
	return &utlsStdConn{UConn: uConn}, st.NegotiatedProtocol, nil
}

func (e *SharedEnv) canUseUTLS() bool {
	return e != nil &&
		e.BaseTransport != nil &&
		e.BaseTransport.DialContext != nil &&
		e.BaseTransport.DialTLSContext == nil &&
		e.BaseTransport.TLSClientConfig == nil
}

// BrowserTransport 返回带 Chrome TLS 指纹的传输层（仅生产代理拨号场景启用；测试自定义 TLS 时退回 BaseTransport）。
func (e *SharedEnv) BrowserTransport() http.RoundTripper {
	if e == nil {
		return http.DefaultTransport
	}
	e.browserOnce.Do(func() {
		if e.canUseUTLS() {
			e.browserRT = newBrowserRoundTripper(e.BaseTransport)
		} else {
			e.browserRT = e.BaseTransport
		}
	})
	if e.browserRT == nil {
		return e.BaseTransport
	}
	return e.browserRT
}

// NewBrowserClient 基于 BrowserTransport 创建模拟桌面浏览器 TLS 指纹的 HTTP 客户端。
// 与 NewClient 相同：刻意不设 http.Client.Timeout，超时统一由外层 ctx 控制。
// maxRedirects == 0 表示禁止跟随重定向；maxRedirects < 0 使用默认值 5。
func (e *SharedEnv) NewBrowserClient(maxRedirects int) *http.Client {
	if maxRedirects < 0 {
		maxRedirects = 5
	}
	return &http.Client{
		Transport: e.BrowserTransport(),
		Timeout:   0,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}
