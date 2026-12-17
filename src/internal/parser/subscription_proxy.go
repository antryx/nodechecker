package parser

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

type proxyConnectStatusError struct {
	statusCode int
}

func (e *proxyConnectStatusError) Error() string {
	return fmt.Sprintf("订阅前置代理 CONNECT 失败：HTTP %d", e.statusCode)
}

// parseSubscriptionProxy accepts only explicit proxy URLs. The configured proxy
// is trusted to honor the target address; proxy authentication is kept in URL.User.
func parseSubscriptionProxy(raw string) (*url.URL, error) {
	p, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || p == nil || p.Hostname() == "" || p.Opaque != "" || p.RawQuery != "" || p.Fragment != "" || (p.Path != "" && p.Path != "/") {
		return nil, fmt.Errorf("sub_proxy 地址不合法")
	}
	if portStr := p.Port(); portStr != "" {
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("sub_proxy 端口不合法: %s", portStr)
		}
	}
	switch strings.ToLower(p.Scheme) {
	case "http", "https", "socks5", "socks5h":
		p.Scheme = strings.ToLower(p.Scheme)
	default:
		return nil, fmt.Errorf("sub_proxy 仅支持 http、https、socks5 或 socks5h")
	}
	return p, nil
}

// ValidateSubscriptionProxy validates a configured HTTP(S) or SOCKS proxy URL.
func ValidateSubscriptionProxy(raw string) error {
	_, err := parseSubscriptionProxy(raw)
	return err
}

type proxyLookupFunc func(context.Context, string, string) ([]netip.Addr, error)

// pinnedSubscriptionProxy resolves and checks every destination locally. It
// connects the trusted proxy to a checked IP, not the original DNS name, while
// preserving the HTTP Host header and the destination TLS server name. A new
// transport for each request also applies the check on every redirect.
type pinnedSubscriptionProxy struct {
	proxy  *url.URL
	lookup proxyLookupFunc
	roots  *x509.CertPool
}

func (p *pinnedSubscriptionProxy) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, fmt.Errorf("订阅请求为空")
	}
	host := req.URL.Hostname()
	port := req.URL.Port()
	if port == "" {
		if req.URL.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	ips, err := p.lookup(req.Context(), "ip", host)
	if err != nil {
		return nil, fmt.Errorf("订阅目标 DNS 解析失败: %w", err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("订阅地址无可用 IP")
	}
	for _, ip := range ips {
		if !isPublicOrLoopbackIP(ip) {
			return nil, fmt.Errorf("订阅目标解析到内网/保留地址，已拒绝（确有需要时设 inputs.allow_private_hosts: true）")
		}
	}
	var last error
	for _, ip := range ips {
		clone := req.Clone(req.Context())
		target := net.JoinHostPort(ip.Unmap().String(), port)
		tr := &http.Transport{TLSClientConfig: &tls.Config{ServerName: host, RootCAs: p.roots}}
		if p.proxy.Scheme == "socks5" || p.proxy.Scheme == "socks5h" {
			// SOCKS connects to the literal address, then sends origin-form HTTP.
			tr.Proxy = http.ProxyURL(p.proxy)
			clone.URL.Host = target
			if clone.Host == "" {
				clone.Host = req.URL.Host
			}
		} else {
			// CONNECT even for HTTP: an absolute-form proxy request targeting an
			// IP causes conforming proxies to replace the original Host header.
			tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
				return p.dialTunnel(ctx, network, target)
			}
		}
		resp, err := tr.RoundTrip(clone)
		if err == nil {
			// Redirect resolution and relative Location headers must use the
			// original hostname, not the temporary pinned IP URL.
			resp.Request = req
			resp.Body = &subscriptionProxyBody{ReadCloser: resp.Body, transport: tr}
			return resp, nil
		}
		tr.CloseIdleConnections()
		last = err
		if err := req.Context().Err(); err != nil {
			return nil, err
		}
	}
	return nil, last
}

// dialTunnel uses a trusted HTTP(S) proxy to connect to an already checked IP.
// It preserves the original destination authority inside the tunnel.
func (p *pinnedSubscriptionProxy) dialTunnel(ctx context.Context, network, target string) (net.Conn, error) {
	proxyAddr := p.proxy.Host
	if p.proxy.Port() == "" {
		port := "80"
		if p.proxy.Scheme == "https" {
			port = "443"
		}
		proxyAddr = net.JoinHostPort(p.proxy.Hostname(), port)
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, network, proxyAddr)
	if err != nil {
		return nil, err
	}
	rawConn := conn
	stop := context.AfterFunc(ctx, func() { rawConn.Close() })
	ok := false
	defer func() {
		stop()
		if !ok {
			conn.Close()
		}
	}()
	if p.proxy.Scheme == "https" {
		tlsConn := tls.Client(conn, &tls.Config{ServerName: p.proxy.Hostname(), RootCAs: p.roots})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return nil, err
		}
		conn = tlsConn
	}
	connect := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: target}, Host: target, Header: make(http.Header)}
	if p.proxy.User != nil {
		password, _ := p.proxy.User.Password()
		encoded := base64.StdEncoding.EncodeToString([]byte(p.proxy.User.Username() + ":" + password))
		connect.Header.Set("Proxy-Authorization", "Basic "+encoded)
	}
	if err := connect.Write(conn); err != nil {
		return nil, err
	}
	limited := &proxyHandshakeReader{conn: conn, remaining: 64 * 1024}
	reader := bufio.NewReader(limited)
	response, err := http.ReadResponse(reader, connect)
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		return nil, &proxyConnectStatusError{statusCode: response.StatusCode}
	}
	limited.complete = true
	ok = true
	return &bufferedProxyConn{Conn: conn, reader: reader}, nil
}

// Bound the untrusted proxy response headers without limiting tunneled traffic.
type proxyHandshakeReader struct {
	conn      net.Conn
	remaining int
	complete  bool
}

func (r *proxyHandshakeReader) Read(b []byte) (int, error) {
	if !r.complete {
		if r.remaining <= 0 {
			return 0, fmt.Errorf("订阅代理响应头超过 64 KiB")
		}
		if len(b) > r.remaining {
			b = b[:r.remaining]
		}
	}
	n, err := r.conn.Read(b)
	if !r.complete {
		r.remaining -= n
	}
	return n, err
}

type bufferedProxyConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedProxyConn) Read(b []byte) (int, error) { return c.reader.Read(b) }

type subscriptionProxyBody struct {
	io.ReadCloser
	transport *http.Transport
}

func (b *subscriptionProxyBody) Close() error {
	err := b.ReadCloser.Close()
	b.transport.CloseIdleConnections()
	return err
}
