package tester

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/proxyclient"
)

type speedMeasureResult struct {
	mbps       float64
	ok         bool
	connectMs  float64
	transferMs float64
	steady     bool
	// 命中第几个测速源（1 起）与源总数；failedMs 是命中前在失败源上耗掉的毫秒数。
	// 只用于诊断链路，让"回退惩罚"和"节点间用了不同 CDN"这两件事可以被量出来。
	sourceIdx   int
	sourceCount int
	failedMs    float64
}

const (
	// 预热窗口保持 500ms：缩短它会让快节点落进"短稳态窗口"，实测数值反而低约 20%（噪声
	// 与真实差异混在一起、方向不稳定），所以不动这块，只加"读满目标窗口即停"的收尾。
	speedWarmupMinTime  = 500 * time.Millisecond
	speedWarmupMinBytes = 128 * 1024
	// 判定"稳态"至少要有 500ms 窗口（更短会被单个 TCP 窗口的抖动带偏）。这是门槛不是目标：
	// 把它抬到 1.5s 会把 13~20MB/s 的节点打回"含爬坡的整段平均"，实测数值反而低 22%。
	speedSteadyMinTime = 500 * time.Millisecond
	// 单个测速源跑不起来（750ms 内连预热需要的 128KB 都拿不到，即 <0.17MB/s）时
	// 直接放弃它去试下一个源，不再把单源预算耗满。回退链本身一个不少。
	speedHopelessSourceAfter = 750 * time.Millisecond
	// 目标测量窗口：读满 1.5s 即收尾，既拿到足够长的样本，也不把剩余预算下完。
	// 同一作业内对照（215 节点、3 条订阅、32 并发）：墙钟 -11%~-18%、测速阶段 -16%、
	// 流量 -15%；<2MB/s 的慢节点数值 +14%~+58%（不再被"含爬坡的 4s 截断窗口"压低）。
	speedSteadyTarget   = 1500 * time.Millisecond
	speedSteadyMinBytes = 256 * 1024
)

// errSteadyWindowReached 表示"目标测量窗口已读满"的主动收尾，和网络错误、
// 字节预算耗尽一样属于可接受的成功结束。
var errSteadyWindowReached = errors.New("speed: steady window reached")

func speedHeaderTimeout(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		return 0
	}
	if timeout >= 6*time.Second {
		// 4s 会让"主源被屏蔽"的节点白等 4 秒才换源；3s 仍覆盖绝大多数代理的
		// 建连+响应头（实测整轮 -1s/节点级别的浪费，且不至于误杀慢源）。
		return 3 * time.Second
	}
	return timeout
}

func formatSpeedStageDetail(sr speedMeasureResult, queued time.Duration) string {
	detail := fmt.Sprintf("%.2f MB/s", sr.mbps)
	var meta []string
	if queued >= 100*time.Millisecond {
		meta = append(meta, fmt.Sprintf("排队 %.1fs", queued.Seconds()))
	}
	if sr.ok {
		if sr.sourceCount > 0 && sr.sourceIdx > 0 {
			meta = append(meta, fmt.Sprintf("源 %d/%d", sr.sourceIdx, sr.sourceCount))
		}
		if sr.failedMs >= 1000 {
			meta = append(meta, fmt.Sprintf("先失败 %.1fs", sr.failedMs/1000))
		}
		if sr.connectMs > 0 {
			meta = append(meta, fmt.Sprintf("启动等待 %.0fms", sr.connectMs))
		}
		if sr.steady {
			meta = append(meta, fmt.Sprintf("稳态 %.2fs", sr.transferMs/1000))
		} else if sr.transferMs > 0 {
			meta = append(meta, fmt.Sprintf("传输 %.2fs", sr.transferMs/1000))
		}
	}
	if len(meta) > 0 {
		detail += " (" + strings.Join(meta, ", ") + ")"
	}
	return detail
}

// measureDownloadSpeed 下载定量数据流并按底层网卡实际字节读取速率计算 MB/s（支持单流/多流及备用 CDN 自动回退）
func (r *Runner) measureDownloadSpeed(ctx context.Context, pClient *proxyclient.Client) float64 {
	return r.measureDownloadSpeedDetailed(ctx, pClient).mbps
}

func (r *Runner) measureDownloadSpeedDetailed(ctx context.Context, pClient *proxyclient.Client) speedMeasureResult {
	dlMB := r.cfg.SpeedTest.DownloadMB
	if dlMB > config.MaxSpeedDownloadMB {
		dlMB = config.MaxSpeedDownloadMB
	}
	maxBytes := int64(dlMB) * 1024 * 1024
	if maxBytes <= 0 {
		maxBytes = int64(config.DefaultConfig().SpeedTest.DownloadMB) * 1024 * 1024
	}
	timeoutSec := r.cfg.SpeedTest.TimeoutSec
	if timeoutSec > config.MaxSpeedTimeoutSec {
		timeoutSec = config.MaxSpeedTimeoutSec
	}
	timeout := time.Duration(timeoutSec) * time.Second
	streams := min(max(r.cfg.SpeedTest.Streams, 1), config.MaxSpeedStreams)

	speedCtx := ctx
	if timeout > 0 {
		var cancel context.CancelFunc
		speedCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	headerTimeout := speedHeaderTimeout(timeout)

	urls := speedTestURLOrder(r.cfg.SpeedTest)

	streams, perStreamBytes := downloadStreamBudget(maxBytes, streams)
	deadline, hasDeadline := speedCtx.Deadline()
	var failedMs float64
	for i, dlURL := range urls {
		if speedCtx.Err() != nil {
			return speedMeasureResult{}
		}
		attemptTimeout := timeout
		attemptHeaderTimeout := headerTimeout
		if hasDeadline {
			remaining := time.Until(deadline)
			if remaining <= 200*time.Millisecond {
				return speedMeasureResult{}
			}
			attemptTimeout = remaining
			urlsLeft := len(urls) - i
			if urlsLeft == 2 {
				// 仅剩 1 个备用源时：保留兜底预算，防止主源 200 后慢速卡死耗光整个测速超时。
				reserve := min(max(timeout/3, headerTimeout), remaining/2)
				attemptTimeout = remaining - reserve
			} else if urlsLeft > 2 {
				// 多备用源时按剩余源数保底预留，避免 remaining/2 几何折半挤压尾源。
				share := remaining / time.Duration(urlsLeft)
				reserveEach := min(share, 2*time.Second)
				attemptTimeout = remaining - reserveEach*time.Duration(urlsLeft-1)
			}
			if attemptHeaderTimeout > attemptTimeout {
				attemptHeaderTimeout = attemptTimeout
			}
		}
		adjusted := adjustCloudflareBytesParam(dlURL, perStreamBytes)
		attemptStart := time.Now()
		res := r.tryDownloadStreamsDetailed(speedCtx, pClient, adjusted, perStreamBytes, streams, attemptTimeout, attemptHeaderTimeout)
		if res.ok {
			res.mbps = math.Round(res.mbps*100) / 100
			res.sourceIdx = i + 1
			res.sourceCount = len(urls)
			res.failedMs = failedMs
			return res
		}
		failedMs += float64(time.Since(attemptStart).Milliseconds())
	}
	return speedMeasureResult{}
}

// speedTestURLOrder 构造测速源尝试顺序：[主测速源] + fallback_urls（去重，保持原序）。
func speedTestURLOrder(cfg config.SpeedTestConfig) []string {
	urls := make([]string, 0, 1+len(cfg.FallbackURLs))
	seen := make(map[string]struct{}, 1+len(cfg.FallbackURLs))
	add := func(raw string) {
		u := strings.TrimSpace(raw)
		if u == "" {
			return
		}
		if _, exists := seen[u]; exists {
			return
		}
		seen[u] = struct{}{}
		urls = append(urls, u)
	}
	add(cfg.DownloadURL)
	for _, u := range cfg.FallbackURLs {
		add(u)
	}
	return urls
}

// downloadStreamBudget 限制单次测速尝试读取的响应体字节数（不含协议开销，见 download_mb 说明）。
func downloadStreamBudget(maxBytes int64, streams int) (int, int64) {
	streams = min(max(streams, 1), config.MaxSpeedStreams)
	if int64(streams) > maxBytes {
		streams = int(maxBytes)
	}
	return streams, maxBytes / int64(streams)
}

// looksLikeHTMLResponse 只拒绝可识别的 HTML 文档，而不是所有文本：部分合法测速文件本身就是纯文本。
func looksLikeHTMLResponse(prefix []byte) bool {
	s := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(string(prefix), "\ufeff")))
	return strings.HasPrefix(s, "<!doctype html") || strings.HasPrefix(s, "<html") || strings.HasPrefix(s, "<head") || strings.HasPrefix(s, "<body")
}

func adjustCloudflareBytesParam(rawURL string, maxBytes int64) string {
	u, err := url.Parse(rawURL)
	if err != nil || !strings.EqualFold(u.Hostname(), "speed.cloudflare.com") || u.Path != "/__down" {
		return rawURL
	}
	query := u.Query()
	if !query.Has("bytes") {
		return rawURL
	}
	query.Set("bytes", fmt.Sprint(maxBytes))
	u.RawQuery = query.Encode()
	return u.String()
}

func (r *Runner) tryDownloadStreamsDetailed(
	parentCtx context.Context,
	pClient *proxyclient.Client,
	dlURL string,
	perStreamBytes int64,
	streams int,
	timeout time.Duration,
	headerTimeout time.Duration,
) speedMeasureResult {
	if perStreamBytes <= 0 || streams <= 0 {
		return speedMeasureResult{}
	}
	dlCtx := parentCtx
	cancel := func() {}
	ownDeadline := timeout > 0
	if ownDeadline {
		dlCtx, cancel = context.WithTimeout(parentCtx, timeout)
	}
	ownDeadlineExpired := func() bool {
		return ownDeadline && dlCtx.Err() == context.DeadlineExceeded && parentCtx.Err() == nil
	}
	defer cancel()

	start := time.Now()

	type streamOutcome struct {
		bytes           int64
		firstBodyAt     time.Time
		wireAtFirstBody uint64
		finishedAt      time.Time
		wireAtFinish    uint64
		accepted        bool
	}
	outcomes := make([]streamOutcome, streams)

	var (
		copiedTotal           atomic.Int64
		sawOtherStreamTraffic atomic.Bool
		failedWithBytes       atomic.Bool
		wg                    sync.WaitGroup

		timingMu        sync.Mutex
		bodyStarted     bool
		bodyStart       time.Time
		wireAtBodyStart uint64

		warmDone        atomic.Bool
		warmStart       time.Time
		wireAtWarm      uint64
		copiedAtWarm    int64
		lastAcceptedEnd time.Time
		wireAtLastEnd   uint64

		// 看门狗：正文开始流动后 speedHopelessSourceAfter 内连 128KB 都吐不出来
		//（<0.17MB/s），放弃该源换下一个——这类源读满预算也凑不出稳态窗口。
		hopelessTimer *time.Timer
	)
	defer func() {
		if hopelessTimer != nil {
			hopelessTimer.Stop()
		}
	}()

	for streamIdx := range streams {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			outcome := streamOutcome{}
			defer func() {
				if outcome.finishedAt.IsZero() {
					outcome.finishedAt = time.Now()
				}
				outcome.wireAtFinish = pClient.BytesRead.Load()
				outcomes[idx] = outcome
			}()
			reqCtx, cancelReq := context.WithCancel(dlCtx)
			defer cancelReq()

			var gotHeader atomic.Bool
			var headerTimer *time.Timer
			if headerTimeout > 0 {
				headerTimer = time.AfterFunc(headerTimeout, func() {
					if !gotHeader.Load() {
						cancelReq()
					}
				})
				defer headerTimer.Stop()
			}

			cli := &http.Client{Transport: pClient.Transport}
			req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, dlURL, nil)
			if err != nil {
				return
			}
			req.Header.Set("User-Agent", probeUserAgent)
			req.Header.Set("Accept-Encoding", "identity")

			resp, err := cli.Do(req)
			if err != nil {
				return
			}
			// 响应头已到达：立即停掉响应头超时器，正文嗅探与读取交由 dlCtx（attemptTimeout）约束。
			gotHeader.Store(true)
			if headerTimer != nil {
				headerTimer.Stop()
			}
			defer resp.Body.Close()
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				sawOtherStreamTraffic.Store(true)
				return
			}
			// Limit the source before bufio can prefetch. Otherwise a small
			// per-stream budget can still be consumed by a 4 KiB reader buffer.
			reader := bufio.NewReader(io.LimitReader(resp.Body, perStreamBytes))
			if peekLen := int(min(perStreamBytes, 512)); peekLen > 0 {
				prefix, peekErr := reader.Peek(peekLen)
				if looksLikeHTMLResponse(prefix) {
					sawOtherStreamTraffic.Store(true)
					return
				}
				// Peek 的错误不能被忽略并继续当成功。EOF 且已有前缀可以交给
				// 下面的 Read 循环正式分类；意外 EOF/重置直接使该流失败。
				if peekErr != nil && !errors.Is(peekErr, io.EOF) {
					return
				}
			}

			limited := io.LimitReader(reader, perStreamBytes)
			buf := make([]byte, 64*1024)
			emptyReads := 0
			var readErr error
			for {
				nr, err := limited.Read(buf)
				readErr = err
				if nr > 0 {
					emptyReads = 0
					if outcome.bytes == 0 {
						outcome.firstBodyAt = time.Now()
						outcome.wireAtFirstBody = pClient.BytesRead.Load()
						// 排除 TCP/代理/TLS 握手、HTTP 响应头与 HTML 嗅探耗时，
						// 只从真正交付正文的首个块开始计时；零字节流不能影响体开始时间。
						timingMu.Lock()
						if !bodyStarted {
							bodyStarted = true
							bodyStart = outcome.firstBodyAt
							wireAtBodyStart = outcome.wireAtFirstBody
							// 看门狗只能在"正文开始流动"之后启动：建连与握手本身可能就要
							// 几百毫秒，从请求发起时刻计时会把正常节点误杀。
							if ownDeadline && hopelessTimer == nil {
								hopelessTimer = time.AfterFunc(speedHopelessSourceAfter, func() {
									if copiedTotal.Load() < speedWarmupMinBytes {
										cancel()
									}
								})
							}
						}
						timingMu.Unlock()
					}
					outcome.bytes += int64(nr)
					curCopied := copiedTotal.Add(int64(nr))
					if !warmDone.Load() && curCopied >= speedWarmupMinBytes {
						timingMu.Lock()
						if !warmDone.Load() && bodyStarted && time.Since(bodyStart) >= speedWarmupMinTime {
							warmStart = time.Now()
							wireAtWarm = pClient.BytesRead.Load()
							copiedAtWarm = curCopied
							warmDone.Store(true)
						}
						timingMu.Unlock()
					}
				} else if readErr == nil {
					emptyReads++
					if emptyReads >= 100 {
						// 持续 0,nil 不是干净 EOF，也不应被当作完整下载。
						readErr = io.ErrNoProgress
						break
					}
				}
				if readErr == nil && warmDone.Load() {
					// 目标窗口已读满：主动收尾，避免把剩余预算全下载完再算平均。
					timingMu.Lock()
					ws := warmStart
					timingMu.Unlock()
					if !ws.IsZero() && time.Since(ws) >= speedSteadyTarget {
						readErr = errSteadyWindowReached
					}
				}
				if readErr != nil {
					break
				}
			}

			// 只有干净 EOF、达到字节预算、稳态窗口读满，或明确由本站 own timeout
			// 导致的截止才能接受该流。父级取消和普通网络超时/重置都不是成功证据。
			switch {
			case outcome.bytes >= perStreamBytes:
				outcome.accepted = outcome.bytes > 0
			case errors.Is(readErr, io.EOF):
				outcome.accepted = outcome.bytes > 0
			case errors.Is(readErr, errSteadyWindowReached):
				outcome.accepted = outcome.bytes > 0
			case readErr != nil && ownDeadlineExpired():
				outcome.accepted = outcome.bytes > 0
			}
			if !outcome.accepted && outcome.bytes > 0 {
				failedWithBytes.Store(true)
			}
		}(streamIdx)
	}

	wg.Wait()

	// 只汇总结束状态有效的流。失败流的字节不能进入分子，零字节/未完成流
	// 也不能通过 lastAcceptedEnd 把分母拉到自己的超时时刻。
	const minUsefulBytes = 32 * 1024
	var acceptedCount int
	var totalCopied int64
	var acceptedBodyStart time.Time
	var acceptedWireAtBodyStart uint64
	for _, outcome := range outcomes {
		if !outcome.accepted {
			continue
		}
		acceptedCount++
		totalCopied += outcome.bytes
		if acceptedBodyStart.IsZero() || outcome.firstBodyAt.Before(acceptedBodyStart) {
			acceptedBodyStart = outcome.firstBodyAt
			acceptedWireAtBodyStart = outcome.wireAtFirstBody
		}
		if outcome.finishedAt.After(lastAcceptedEnd) {
			lastAcceptedEnd = outcome.finishedAt
			wireAtLastEnd = outcome.wireAtFinish
		}
	}
	if acceptedCount == 0 || totalCopied < minUsefulBytes {
		return speedMeasureResult{}
	}
	bodyStart = acceptedBodyStart
	wireAtBodyStart = acceptedWireAtBodyStart

	end := lastAcceptedEnd
	if end.IsZero() {
		end = time.Now()
	}

	// 仅在单流且未见拒绝/额外流流量时使用底层线速字节差；多流或存在被拒流时改用已接受响应体字节数，防止旧连接或失败流污染吞吐。
	useWire := streams == 1 && !sawOtherStreamTraffic.Load() && wireAtLastEnd > wireAtBodyStart

	var (
		elapsed    time.Duration
		totalBytes uint64
		steady     bool
	)
	if !failedWithBytes.Load() && warmDone.Load() && end.Sub(warmStart) >= speedSteadyMinTime &&
		totalCopied >= copiedAtWarm && (totalCopied-copiedAtWarm) >= speedSteadyMinBytes {
		elapsed = end.Sub(warmStart)
		steady = true
		if useWire && wireAtLastEnd > wireAtWarm {
			totalBytes = wireAtLastEnd - wireAtWarm
		} else {
			totalBytes = uint64(totalCopied - copiedAtWarm)
		}
	} else {
		elapsed = end.Sub(bodyStart)
		if useWire {
			totalBytes = wireAtLastEnd - wireAtBodyStart
		} else {
			totalBytes = uint64(totalCopied)
		}
	}

	if elapsed <= 0 || totalBytes == 0 {
		return speedMeasureResult{}
	}

	mbPerSec := float64(totalBytes) / elapsed.Seconds() / (1024.0 * 1024.0)
	return speedMeasureResult{
		mbps:       mbPerSec,
		ok:         true,
		connectMs:  roundMs(bodyStart.Sub(start)),
		transferMs: roundMs(elapsed),
		steady:     steady,
	}
}
