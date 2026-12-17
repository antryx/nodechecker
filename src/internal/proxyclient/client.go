package proxyclient

import (
	"context"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/juju/ratelimit"
	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/component/resolver"
	_ "github.com/metacubex/mihomo/config"
	"github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/dns"
	"github.com/metacubex/mihomo/log"

	"github.com/antryx/nodechecker/internal/config"
)

// SetupMihomo 初始化 Mihomo 日志级别与全局 DNS 解析器
func SetupMihomo(dnsServers []string, enableIPv6 bool) {
	// 静默 Mihomo 内部冗余日志，避免干扰 CLI 进度输出
	log.SetLevel(log.SILENT)
	resolver.DisableIPv6 = !enableIPv6

	if len(dnsServers) == 0 {
		dnsServers = config.DefaultDNSServers()
	}

	parsed, err := dns.ParseNameServer(dnsServers)
	if err != nil || len(parsed) == 0 {
		return
	}

	cfg := dns.Config{
		Main:        parsed,
		Default:     parsed,
		ProxyServer: parsed,
		IPv6:        enableIPv6,
	}
	resolvers := dns.NewResolver(cfg)
	if resolvers.Resolver != nil {
		resolver.DefaultResolver = resolvers.Resolver
		resolver.SystemResolver = resolvers.Resolver
		if resolvers.ProxyResolver != nil && !resolvers.ProxyResolver.Invalid() {
			resolver.ProxyServerHostResolver = resolvers.ProxyResolver
		} else {
			resolver.ProxyServerHostResolver = resolvers.Resolver
		}
	}
}

type throttleState struct {
	active bool
	ctx    context.Context
}

// Client 封装单个 Mihomo 代理节点的 HTTP 传输层与连接生命周期管理
type Client struct {
	Proxy     constant.Proxy
	Transport *http.Transport
	BytesRead atomic.Uint64

	ctx      context.Context
	cancel   context.CancelFunc
	bucket   *ratelimit.Bucket
	throttle atomic.Pointer[throttleState]
	conns    sync.Map // map[*countingConn]struct{}
}

// SetThrottle 控制是否对当前客户端的数据读取应用全局限速桶（仅测速阶段开启）
func (c *Client) SetThrottle(on bool) {
	if c == nil {
		return
	}
	c.throttle.Store(&throttleState{active: on})
}

// SetThrottleContext 开启/关闭全局限速，并绑定当次测速的 ctx。
// ctx 取消时会立即唤醒限速令牌等待，避免低限速超时后仍占住 speedSem。
func (c *Client) SetThrottleContext(on bool, ctx context.Context) {
	if c == nil {
		return
	}
	if !on {
		ctx = nil
	}
	c.throttle.Store(&throttleState{active: on, ctx: ctx})
}

// BindThrottleContext 在当前已开启限速时临时替换为更短的请求 ctx，返回恢复函数。
func (c *Client) BindThrottleContext(ctx context.Context) func() {
	if c == nil {
		return func() {}
	}
	prev := c.throttle.Load()
	if prev == nil || !prev.active {
		return func() {}
	}
	c.throttle.Store(&throttleState{active: true, ctx: ctx})
	return func() {
		c.throttle.Store(prev)
	}
}

// New 根据标准化后的 Mihomo 节点 map 创建独立代理客户端
func New(rawConfig map[string]any, bucket *ratelimit.Bucket) (cli *Client, err error) {
	if rawConfig == nil {
		return nil, fmt.Errorf("节点配置为空")
	}

	defer func() {
		if r := recover(); r != nil {
			cli = nil
			err = fmt.Errorf("内核解析节点异常: %v", r)
		}
	}()

	cloned := maps.Clone(rawConfig)
	mProxy, parseErr := adapter.ParseProxy(cloned)
	if parseErr != nil {
		return nil, parseErr
	}

	ctx, cancel := context.WithCancel(context.Background())
	c := &Client{
		Proxy:  mProxy,
		ctx:    ctx,
		cancel: cancel,
		bucket: bucket,
	}

	forceH2 := true
	if netType, ok := cloned["network"].(string); ok && (netType == "xhttp" || netType == "splithttp") {
		forceH2 = false
	}

	c.Transport = &http.Transport{
		DialContext: func(reqCtx context.Context, network, addr string) (net.Conn, error) {
			return c.dialContext(reqCtx, addr)
		},
		ForceAttemptHTTP2:   forceH2,
		DisableKeepAlives:   false,
		Proxy:               nil, // 严禁走本机系统代理环境变量
		MaxIdleConns:        16,
		MaxIdleConnsPerHost: 6,
		IdleConnTimeout:     8 * time.Second,
		// Requests are bounded by their stage contexts or HTTPClient timeout.
		// Fixed transport limits here would silently override configured longer timeouts.
	}

	return c, nil
}

func (c *Client) dialContext(reqCtx context.Context, addr string) (net.Conn, error) {
	mergedCtx, mergedCancel := context.WithCancel(reqCtx)
	stop := context.AfterFunc(c.ctx, func() {
		mergedCancel()
	})
	defer mergedCancel()
	defer stop()

	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	u64Port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("非法端口 %s: %w", portStr, err)
	}

	meta := &constant.Metadata{
		Host:    host,
		DstPort: uint16(u64Port),
	}
	if addrIP, parseErr := netip.ParseAddr(host); parseErr == nil {
		meta.DstIP = addrIP.Unmap()
		meta.Host = ""
	}

	rawConn, err := c.Proxy.DialContext(mergedCtx, meta)
	if err != nil {
		return nil, err
	}

	cc := &countingConn{
		Conn:        rawConn,
		ctx:         c.ctx,
		readCounter: &c.BytesRead,
		bucket:      c.bucket,
		throttle:    &c.throttle,
	}
	cc.onClose = func() { c.conns.Delete(cc) }
	c.conns.Store(cc, struct{}{})

	if c.ctx.Err() != nil {
		_ = cc.Close()
		return nil, c.ctx.Err()
	}
	return cc, nil
}

// HTTPClient 生成一个共享当前节点代理连接池的 *http.Client。
// maxRedirects == 0 表示禁止跟随重定向；maxRedirects < 0 使用默认值 5。
func (c *Client) HTTPClient(timeout time.Duration, maxRedirects int) *http.Client {
	if maxRedirects < 0 {
		maxRedirects = 5
	}
	return &http.Client{
		Transport: c.Transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// via 包含初始请求；len(via) > maxRedirects 才允许恰好跟随 maxRedirects 次跳转。
			if len(via) > maxRedirects {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

// Close 强制关闭所有活跃连接与 Mihomo 代理实例，防止文件描述符/NAT表泄漏
func (c *Client) Close() {
	if c == nil {
		return
	}
	if c.cancel != nil {
		c.cancel()
	}
	c.conns.Range(func(k, _ any) bool {
		if cc, ok := k.(*countingConn); ok {
			_ = cc.Close()
		}
		return true
	})
	if c.Transport != nil {
		c.Transport.CloseIdleConnections()
	}
	if c.Proxy != nil {
		_ = c.Proxy.Close()
	}
}

type countingConn struct {
	net.Conn
	ctx         context.Context
	readCounter *atomic.Uint64
	bucket      *ratelimit.Bucket
	throttle    *atomic.Pointer[throttleState]
	onClose     func()
	closeOnce   sync.Once
}

func (cc *countingConn) Read(b []byte) (int, error) {
	n, err := cc.Conn.Read(b)
	if n > 0 {
		cc.readCounter.Add(uint64(n))
		if cc.bucket != nil && cc.throttle != nil {
			if st := cc.throttle.Load(); st != nil && st.active {
				if waitErr := takeTokensWithContext(cc.bucket, int64(n), st.ctx, cc.ctx); waitErr != nil && err == nil {
					err = waitErr
				}
			}
		}
	}
	return n, err
}

// takeTokensWithContext 仅通过 TakeAvailable 分段获取令牌，避免取消后留下负令牌债务拖慢其他节点。
func takeTokensWithContext(bucket *ratelimit.Bucket, count int64, reqCtx, clientCtx context.Context) error {
	remaining := count
	var reqDone, clientDone <-chan struct{}
	if reqCtx != nil {
		reqDone = reqCtx.Done()
	}
	if clientCtx != nil {
		clientDone = clientCtx.Done()
	}
	rate := bucket.Rate()
	for remaining > 0 {
		if reqCtx != nil && reqCtx.Err() != nil {
			return reqCtx.Err()
		}
		if clientCtx != nil && clientCtx.Err() != nil {
			return clientCtx.Err()
		}
		if got := bucket.TakeAvailable(remaining); got > 0 {
			remaining -= got
			if remaining <= 0 {
				return nil
			}
		}
		wait := 50 * time.Millisecond
		if rate > 0 {
			needed := time.Duration(float64(remaining) / rate * float64(time.Second))
			if needed > 0 && needed < wait {
				wait = needed
			}
			if wait < time.Millisecond {
				wait = time.Millisecond
			}
		}
		if reqDone == nil && clientDone == nil {
			time.Sleep(wait)
			continue
		}
		t := time.NewTimer(wait)
		select {
		case <-t.C:
		case <-reqDone:
			t.Stop()
			return reqCtx.Err()
		case <-clientDone:
			t.Stop()
			return clientCtx.Err()
		}
	}
	return nil
}

func (cc *countingConn) Close() error {
	cc.closeOnce.Do(func() {
		if cc.onClose != nil {
			cc.onClose()
		}
	})
	return cc.Conn.Close()
}
