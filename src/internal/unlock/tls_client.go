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

var (
	errNotH2           = errors.New("utls: server did not negotiate h2")
	errH2FlightAborted = errors.New("utls: HTTP/2 connection flight aborted")
)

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

// h2Flight 汇总一次 HTTP/2 连接建立的在途状态，让并发请求共享同一次握手结果。
type h2Flight struct {
	done chan struct{}
	cc   *http2.ClientConn
	err  error
}

// browserRoundTripper 使用 Chrome uTLS 指纹建立代理出站 TLS 连接，
// 并按 ALPN 协商结果分发至 HTTP/2 或 HTTP/1.1 传输层，规避严格 TLS 指纹风控。
type browserRoundTripper struct {
	base      *http.Transport
	dialFn    func(ctx context.Context, addr, host string) (net.Conn, string, error)
	h2Conns   sync.Map // key: addr -> *http2.ClientConn
	h2Flights sync.Map // key: addr -> *h2Flight
}

func newBrowserRoundTripper(base *http.Transport) *browserRoundTripper {
	return &browserRoundTripper{base: base}
}

func (rt *browserRoundTripper) dial(ctx context.Context, addr, host string) (net.Conn, string, error) {
	if rt.dialFn != nil {
		return rt.dialFn(ctx, addr, host)
	}
	return rt.dialUTLS(ctx, addr, host)
}

// roundTripH2 retries only idempotent, bodyless requests after a cached
// HTTP/2 connection fails. The caller can then establish a fresh connection
// instead of returning a transient connection-state error to the probe.
func (rt *browserRoundTripper) roundTripH2(req *http.Request, addr string, cc *http2.ClientConn) (resp *http.Response, err error, retry bool) {
	resp, err = cc.RoundTrip(req)
	if err == nil || req.Context().Err() != nil ||
		(req.Method != http.MethodGet && req.Method != http.MethodHead) ||
		(req.Body != nil && req.Body != http.NoBody) {
		return resp, err, false
	}
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	rt.h2Conns.CompareAndDelete(addr, cc)
	_ = cc.Close()
	return nil, err, true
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

	for attempt := 0; attempt < 2; attempt++ {
		if cached, ok := rt.h2Conns.Load(addr); ok {
			cc := cached.(*http2.ClientConn)
			if cc.CanTakeNewRequest() {
				resp, err, retry := rt.roundTripH2(req, addr, cc)
				if retry && attempt == 0 {
					continue
				}
				return resp, err
			}
			rt.h2Conns.CompareAndDelete(addr, cc)
		}

		// 对同一 addr 的首次 uTLS/ALPN 建连做单飞，直接复用 http2.ClientConn 多路复用，
		// 避免并发请求（如 Gemini 的 /app 与 /）重复握手或触发 http2.Transport 内部并发重拨。
		flight := &h2Flight{done: make(chan struct{})}
		if actual, loaded := rt.h2Flights.LoadOrStore(addr, flight); loaded {
			f := actual.(*h2Flight)
			select {
			case <-f.done:
			case <-req.Context().Done():
				return nil, req.Context().Err()
			}
			if f.err != nil {
				if errors.Is(f.err, errNotH2) {
					return rt.roundTripH1(req, addr, host, nil)
				}
				if req.Context().Err() != nil {
					return nil, req.Context().Err()
				}
				// 领跑者的 ctx 取消或超时不影响仍存活的等待者重试建连。
				if errors.Is(f.err, context.Canceled) || errors.Is(f.err, context.DeadlineExceeded) {
					if attempt == 0 {
						continue
					}
					return nil, errH2FlightAborted
				}
				return nil, f.err
			}
			if f.cc != nil {
				if f.cc.CanTakeNewRequest() {
					resp, err, retry := rt.roundTripH2(req, addr, f.cc)
					if retry && attempt == 0 {
						continue
					}
					return resp, err
				}
				rt.h2Conns.CompareAndDelete(addr, f.cc)
			}
			continue
		}

		flightDone := false
		finishFlight := func(cc *http2.ClientConn, err error) {
			if flightDone {
				return
			}
			flightDone = true
			flight.cc = cc
			flight.err = err
			rt.h2Flights.CompareAndDelete(addr, flight)
			close(flight.done)
		}
		// A panic in the leader must still release every waiter. The panic
		// continues to the surrounding recovery boundary after this defer.
		defer func() {
			if !flightDone {
				finishFlight(nil, errH2FlightAborted)
			}
		}()

		conn, proto, err := rt.dial(req.Context(), addr, host)
		if err != nil {
			finishFlight(nil, err)
			if req.Context().Err() != nil {
				return nil, req.Context().Err()
			}
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				if attempt == 0 {
					continue
				}
				return nil, errH2FlightAborted
			}
			return nil, err
		}

		if proto == "h2" {
			h2Tr := &http2.Transport{DisableCompression: true}
			cc, err := h2Tr.NewClientConn(conn)
			if err != nil {
				_ = conn.Close()
				finishFlight(nil, err)
				return nil, err
			}
			rt.h2Conns.Store(addr, cc)
			finishFlight(cc, nil)
			resp, err, retry := rt.roundTripH2(req, addr, cc)
			if retry && attempt == 0 {
				continue
			}
			return resp, err
		}

		// 非 h2：提前结束单飞让等待者直接走 H1，避免阻塞在领跑者的完整 HTTP 响应上。
		finishFlight(nil, errNotH2)
		return rt.roundTripH1(req, addr, host, conn)
	}
	return nil, errH2FlightAborted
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
			nc, _, err := rt.dial(dctx, daddr, host)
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
			if len(via) > maxRedirects {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}
