package tester

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/debuglog"
	"github.com/antryx/nodechecker/internal/parser"
	"github.com/antryx/nodechecker/internal/proxyclient"
	"github.com/antryx/nodechecker/internal/unlock"
)

// testSingleNodeAttempt 单次完整检测（一个节点一轮：延迟 → 落地识别 → IP 情报 → 带宽），并把过程写入诊断链路。
// 情报 trace 与落地国家作为返回值交回；整节点重测共享同一份 nodeBudget，避免重置总预算。
func (r *Runner) testSingleNodeAttempt(ctx context.Context, entry parser.NodeEntry, attempt, maxAttempts int, budget *nodeBudget, tr *debuglog.NodeTrace) (rep NodeReport, attemptCountry string, attemptUnlock []debuglog.UnlockTraceLine) {
	defer func() {
		if !rep.Alive && rep.ErrorMsg != "" && r.cfg != nil && !r.cfg.Output.IncludeServerColumn {
			rep.ErrorMsg = sanitizeServerFromError(rep.ErrorMsg, rep.Server)
		}
	}()

	if entry.ParseError != "" || entry.RawConfig == nil {
		msg := entry.ParseError
		if msg == "" {
			msg = "节点配置为空或无法解析"
		}
		return deadReportKind(entry, msg, "parse"), "", nil
	}

	parseStart := time.Now()
	pClient, err := proxyclient.New(entry.RawConfig)
	if err != nil {
		return deadReportKind(entry, err.Error(), "parse"), "", nil
	}
	defer pClient.Close()
	if budget == nil {
		budget = newNodeBudget(r.nodeBudgetDuration())
	}

	rep = NodeReport{
		Index:    entry.Index,
		Name:     entry.Name,
		Type:     entry.Type,
		Server:   entry.Server,
		Source:   entry.Source,
		Region:   "-",
		Unlocks:  make(map[string]unlock.Result),
		Attempts: attempt,
	}
	if tr != nil {
		tr.Attempts = attempt
		tr.Stages = append(tr.Stages, debuglog.Stage{
			Name:    fmt.Sprintf("第 %d 次尝试 · 内核节点解析", attempt),
			Elapsed: msSince(parseStart),
			OK:      true,
			Detail:  fmt.Sprintf("protocol=%s server=%s", rep.Type, rep.Server),
		})
	}
	if rep.Name == "" {
		rep.Name = pClient.Proxy.Name()
	}
	if rep.Type == "" || rep.Type == "unknown" {
		rep.Type = strings.ToLower(pClient.Proxy.Type().String())
	}

	// 阶段 1a：轻量冷启动探活（不占用 heavySem，使死节点快速排空）
	var (
		coldElapsed      time.Duration
		coldStart        time.Time
		tunnelProvenHTTP bool
	)
	if r.cfg.Latency.Enabled {
		coldStart = time.Now()
		latCtx, cancelLat := budget.context(ctx)
		_, tunnelProvenHTTP = r.probeColdConnect(latCtx, pClient, &rep)
		cancelLat()
		coldElapsed = time.Since(coldStart)
		budget.settle(coldElapsed)
		if ctx.Err() != nil && !rep.Alive {
			// 父任务取消发生在途时，不能把 context canceled 当成节点网络故障。
			rep.FailureKind = "cancelled"
			rep.ErrorMsg = "任务已取消"
			rep.FailureReason = ReasonNone
			if r.cfg.Latency.Enabled {
				addStage(tr, "阶段1 TTFB 探测", coldStart, false, stage1Detail(&rep))
			}
			return rep, attemptCountry, attemptUnlock
		}
		// 预算在冷启动探测期间就耗尽（只有把预算配得比两次探测超时还短才会发生）:
		// 这是「没测完」，不能报成「节点不可达」，也不该触发不可达重测。
		if budget.exhausted() && !rep.Alive && rep.FailureKind == "network" {
			rep.ErrorMsg = "单节点总预算耗尽（node_timeout_sec），延迟探测未完成"
			rep.FailureKind = "budget"
		}
		if (rep.Alive || rep.FailureKind == "budget") && budget.exhausted() {
			addStage(tr, "阶段1 TTFB 探测", coldStart, rep.Alive, stage1Detail(&rep))
			budget.markTruncated(&rep, "延迟采样", tr, coldStart)
			return rep, attemptCountry, attemptUnlock
		}
		// 已收到任何 HTTP 响应（包括非 2xx）都证明请求到达了 HTTP 层；
		// 非 2xx 仍不算可用延迟，但应继续用独立证据判断，而不是直接按死节点早退。
		if !rep.Alive && r.cfg.SpeedTest.SkipIfDead && !tunnelProvenHTTP {
			addStage(tr, "阶段1 TTFB 探测", coldStart, rep.Alive, stage1Detail(&rep))
			return rep, attemptCountry, attemptUnlock
		}
	}

	// 限制同时进入重阶段+测速排队的存活节点总数，降低测速拥塞占满全部 worker 的概率。
	// 严格加锁顺序：speedPipeSem → heavySem → speedSem，排队时间均不计入单节点预算。
	if r.speedPipeSem != nil {
		select {
		case r.speedPipeSem <- struct{}{}:
			defer func() { <-r.speedPipeSem }()
		case <-ctx.Done():
			if r.cfg.Latency.Enabled {
				addStage(tr, "阶段1 TTFB 探测", coldStart, rep.Alive, stage1Detail(&rep))
			}
			if !rep.Alive {
				rep.FailureKind = "cancelled"
				rep.ErrorMsg = "任务已取消"
			}
			return rep, attemptCountry, attemptUnlock
		}
	}

	// 进入重阶段（落地识别 → IP 情报检测）：严格受 concurrent 并发位限制，
	// 排队时间不计入单节点预算，且在进入阶段 4 测速前释放 heavySem。
	earlyExit := false
	releaseHeavy := func() {}
	if r.heavySem != nil {
		select {
		case r.heavySem <- struct{}{}:
			releaseHeavy = func() { <-r.heavySem }
		case <-ctx.Done():
			if r.cfg.Latency.Enabled {
				addStage(tr, "阶段1 TTFB 探测", coldStart, rep.Alive, stage1Detail(&rep))
			}
			if !rep.Alive {
				rep.FailureKind = "cancelled"
				rep.ErrorMsg = "任务已取消"
			}
			return rep, attemptCountry, attemptUnlock
		}
	}

	func() {
		defer releaseHeavy()

		// 阶段 1 只有一次 TTFB 冷启动探测，结果在这里落进诊断链路。
		if r.cfg.Latency.Enabled {
			addStage(tr, "阶段1 TTFB 探测", coldStart, rep.Alive, stage1Detail(&rep))
		}

		// 阶段 2：识别落地 IP 与国家/地区码；关闭时仍可用独立的延迟/连通探测判断存活。
		geoStart := time.Now()
		var country string
		if r.cfg.Network.SkipGeo {
			addStage(tr, "阶段2 落地 IP / 地区识别", geoStart, false, "已跳过（network.skip_geo / -no-geo）")
		} else {
			geoCtx, cancelGeo := budget.context(ctx)
			ip, cc := r.detectLandingGeo(geoCtx, pClient)
			cancelGeo()
			country = cc
			rep.LandingIP = ip
			if country != "" {
				rep.Region = country
			}
			if tr != nil {
				attemptCountry = country
			}
			if country != "" || (!r.cfg.Latency.Enabled && ip != "") {
				rep.Alive = true
				rep.ErrorMsg = ""
				rep.FailureKind = ""
			}
			budget.settle(time.Since(geoStart))
			addStage(tr, "阶段2 落地 IP / 地区识别", geoStart, country != "", fmt.Sprintf("ip=%s loc=%s", rep.LandingIP, rep.Region))
		}
		if budget.exhausted() {
			if !rep.Alive {
				rep.FailureKind = "budget"
				rep.ErrorMsg = "单节点总预算耗尽，落地识别未完成"
			}
			budget.markTruncated(&rep, "落地识别", tr, geoStart)
			earlyExit = true
			return
		}

		// 关闭延迟检测时，单凭 IP 服务失败不能认定节点不可达。
		// 启用 skip_if_dead 且尚无连通证据时，用主/备用探测地址做轻量连通检查，
		// 不记录延迟数值；两者失败才按现有延迟探测策略跳过后续阶段。
		if !r.cfg.Latency.Enabled && !rep.Alive && r.cfg.SpeedTest.SkipIfDead {
			start := time.Now()
			probeCtx, cancelProbe := budget.context(ctx)
			timeout := config.LatencyTimeoutDuration(r.cfg.Latency.TimeoutMS)
			cli := pClient.HTTPClient(timeout, 3)
			first := probeHTTPOnceTimed(probeCtx, cli, r.cfg.Latency.ProbeURL, timeout, false)
			ok := first.OK
			if !ok && probeCtx.Err() == nil && !r.shouldSkipFallbackProbe(rep.Type, rep.Server, first.Err) {
				fallback := r.cfg.Latency.FallbackProbeURL
				if fallback == "" {
					fallback = r.cfg.Latency.ProbeURL
				}
				ok = probeHTTPOnceTimed(probeCtx, cli, fallback, timeout, false).OK
			}
			cancelProbe()
			budget.settle(time.Since(start))
			rep.Alive = ok
			addStage(tr, "连通性确认（未采样延迟）", start, ok, "落地识别未成功，使用主/备用探测地址确认")
			if budget.exhausted() {
				if !ok {
					rep.FailureKind = "budget"
					rep.ErrorMsg = "单节点总预算耗尽，连通性确认未完成"
				}
				budget.markTruncated(&rep, "连通性确认", tr, start)
				earlyExit = true
				return
			}
			if ctx.Err() != nil {
				rep.FailureKind = "cancelled"
				rep.ErrorMsg = "任务已取消"
				earlyExit = true
				return
			}
			if !ok {
				rep.FailureKind = "network"
				rep.ErrorMsg = first.Err
				rep.FailureReason = first.Reason
				if rep.ErrorMsg == "" {
					rep.ErrorMsg = "连通性确认失败"
				}
				earlyExit = true
				return
			}
		}

		// 阶段 3：IP 情报多检测项并发（共用一次出口 IP 画像）
		platformIDs := unlock.ActivePlatformIDs(r.cfg.Unlock.Enabled, r.cfg.Unlock.Platforms)
		if len(platformIDs) > 0 && (rep.Alive || !r.cfg.Latency.Enabled || !r.cfg.SpeedTest.SkipIfDead) {
			unlockStart := time.Now()
			unlockCtx, cancelUnlock := budget.context(ctx)
			env := &unlock.SharedEnv{
				BaseTransport: pClient.Transport,
				// Shared IP/Tor singleflights belong to the whole run, not to
				// this node's short-lived unlock budget.
				RootCtx:        ctx,
				LandingIP:      rep.LandingIP,
				LandingCountry: country,
				IPApiURL:       r.cfg.Unlock.IPApiURL,
				IPHTTPSURL:     r.cfg.Unlock.IPHTTPSURL,
			}
			var traceMu sync.Mutex
			rep.Unlocks = unlock.RunAllTraced(
				unlockCtx,
				env,
				platformIDs,
				r.cfg.Unlock.Concurrent,
				r.cfg.Unlock.TimeoutSec,
				r.cfg.Unlock.Retries,
				func(res unlock.Result, elapsed time.Duration) {
					if tr == nil {
						return
					}
					errMsg := ""
					if res.Err != nil {
						errMsg = res.Err.Error()
					}
					statusText := "未知"
					switch res.Outcome() {
					case "observed":
						statusText = "已获取"
					case "network_error":
						statusText = "网络错误"
					case "skipped":
						statusText = "未检测"
					}
					line := debuglog.UnlockTraceLine{
						Platform:  res.PlatformID,
						Column:    res.ColumnName,
						Status:    statusText,
						Outcome:   res.Outcome(),
						Reason:    res.Reason,
						Evidence:  res.Evidence,
						Note:      res.Note,
						Error:     errMsg,
						ElapsedMs: float64(elapsed.Microseconds()) / 1000,
					}
					traceMu.Lock()
					replaced := false
					for i := range attemptUnlock {
						if attemptUnlock[i].Platform == res.PlatformID {
							if !isWeakUnlockResult(res) || attemptUnlock[i].Outcome == "unknown" || attemptUnlock[i].Outcome == "network_error" || attemptUnlock[i].Outcome == "skipped" {
								attemptUnlock[i] = line
							}
							replaced = true
							break
						}
					}
					if !replaced {
						attemptUnlock = append(attemptUnlock, line)
					}
					traceMu.Unlock()
				},
			)
			cancelUnlock()
			budget.settle(time.Since(unlockStart))
			if !rep.Alive && hasConclusiveUnlock(rep.Unlocks) {
				rep.Alive = true
				rep.ErrorMsg = ""
				rep.FailureKind = ""
			}
			addStage(tr, "阶段3 IP 情报检测", unlockStart, true, fmt.Sprintf("%d 项检测完成", len(rep.Unlocks)))
			if budget.exhausted() {
				cutUnlockResults(rep.Unlocks)
				syncCutUnlockTrace(attemptUnlock, rep.Unlocks)
				if !rep.Alive {
					rep.FailureKind = "budget"
					rep.ErrorMsg = "单节点总预算耗尽，IP 情报检测未完成"
				}
				if budget.markTruncated(&rep, "IP 情报检测", tr, unlockStart) {
					earlyExit = true
					return
				}
			}
		}
	}()
	if earlyExit {
		return rep, attemptCountry, attemptUnlock
	}

	// 阶段 4：受控并发下载测速（独立信号量，避免大量节点同时抢占本地下行带宽导致测速失真）
	// 零带宽自动重测仅重跑阶段 4，复用已测得的延迟、落地与情报结果，避免重复消耗 30 次 RTT 与全部情报请求。
	if r.cfg.SpeedTest.Enabled && (rep.Alive || tunnelProvenHTTP || !r.cfg.Latency.Enabled || !r.cfg.SpeedTest.SkipIfDead) {
		for {
			if budget.exhausted() {
				if !rep.Alive {
					rep.FailureKind = "budget"
					rep.ErrorMsg = "单节点总预算耗尽，带宽测速未完成"
				}
				rep.SpeedFailed = false
				budget.markTruncated(&rep, "带宽测速", tr, time.Now())
				break
			}
			queueStart := time.Now()
			// 排队等测速并发位的时间不计入节点预算：那是别人占着带宽，不是这个节点慢。
			// 排队期间只响应全局取消（ctx），不响应预算。
			var queued time.Duration
			var dlStart time.Time
			var sr speedMeasureResult
			var cancelledWhileQueued bool
			select {
			case r.speedSem <- struct{}{}:
				func() {
					defer func() { <-r.speedSem }()
					queued = time.Since(queueStart)
					dlStart = time.Now()
					speedCtx, cancelSpeed := budget.context(ctx)
					defer cancelSpeed()
					sr = r.measureDownloadSpeedDetailed(speedCtx, pClient)
				}()
			case <-ctx.Done():
				cancelledWhileQueued = true
			}
			if cancelledWhileQueued {
				break
			}
			budget.settle(time.Since(dlStart))
			rep.BandwidthMBps = sr.mbps
			if rep.BandwidthMBps > 0 {
				rep.Alive = true
				rep.ErrorMsg = ""
				rep.FailureKind = ""
			}
			stageName := "阶段4 下载带宽测速"
			if rep.Attempts > attempt {
				stageName = fmt.Sprintf("阶段4 下载带宽测速（第 %d 次）", rep.Attempts)
			}
			addStage(tr, stageName, dlStart, rep.BandwidthMBps > 0, formatSpeedStageDetail(sr, queued))
			// 已经算出带宽数值就不算截断（下载被预算掐断但已拿到足够字节，数值仍有效）
			if rep.BandwidthMBps > 0 {
				rep.SpeedFailed = false
				break
			}
			if budget.exhausted() {
				if !rep.Alive {
					rep.FailureKind = "budget"
					rep.ErrorMsg = "单节点总预算耗尽，带宽测速未完成"
				}
				rep.SpeedFailed = false
				budget.markTruncated(&rep, "带宽测速", tr, dlStart)
				break
			}
			if !rep.Alive {
				break
			}
			rep.SpeedFailed = true
			if !r.cfg.Advanced.Retry.Enabled || rep.Attempts >= maxAttempts || ctx.Err() != nil {
				break
			}
			// 释放测速并发位后再退避，避免睡眠期间占住 speedSem；退避期间取消则不记为已重测。
			backoffStart := time.Now()
			cancelled := false
			select {
			case <-ctx.Done():
				cancelled = true
			case <-time.After(time.Duration(rep.Attempts) * retryBackoffStep):
			}
			budget.settle(time.Since(backoffStart))
			if cancelled || ctx.Err() != nil {
				break
			}
			if markRetryBudgetTruncated(&rep, budget, "带宽测速", tr, backoffStart) {
				break
			}
			rep.Retried = true
			rep.RetryReason = "带宽为 0"
			if tr != nil {
				tr.Stages = append(tr.Stages, debuglog.Stage{
					Name:   fmt.Sprintf("第 %d 次尝试结论：带宽为 0 → 仅重测带宽", rep.Attempts),
					OK:     false,
					Detail: retryReuseDetail(rep),
				})
			}
			rep.Attempts++
			if tr != nil {
				tr.Attempts = rep.Attempts
			}
		}
	}

	if !rep.Alive && rep.ErrorMsg == "" {
		rep.ErrorMsg = "未确认节点连通性"
		rep.FailureKind = "network"
	}
	return rep, attemptCountry, attemptUnlock
}

// testSingleNode 单节点检测入口：执行首次检测，并按配置对“失败 / 零带宽”节点自动重测
func (r *Runner) testSingleNode(ctx context.Context, entry parser.NodeEntry) NodeReport {
	maxAttempts := 1
	if r.cfg.Advanced.Retry.Enabled {
		maxAttempts = max(r.cfg.Advanced.Retry.MaxAttempts, 1)
	}

	var trace *debuglog.NodeTrace
	if r.sink != nil && r.sink.Enabled() && r.debug {
		trace = &debuglog.NodeTrace{
			Index:  entry.Index,
			Name:   entry.Name,
			Type:   entry.Type,
			Server: entry.Server,
			Source: entry.Source,
		}
		// 落地国家在阶段 2 才确定，延迟到 unlock 结果写入前回填
	}

	var rep NodeReport
	// 链路写入放进 defer：无论是正常结束、预算提前收尾还是 panic 被兜住，
	// 每个节点都必须留下一份 node-traces 文件，否则 -debug 的「逐节点链路」承诺就是假的。
	// 写入错误也不再静默丢弃，交给 sink 汇总到运行结束的自检里。
	if trace != nil {
		defer func() {
			if rep.FailureKind == "cancelled" && rep.Attempts == 0 {
				trace.Attempts = 0
			} else {
				trace.Attempts = max(rep.Attempts, 1)
			}
			if err := r.sink.WriteNodeTrace(trace); err != nil {
				r.sink.RecordTraceFailure(entry.Index, entry.Name, err)
			}
		}()
	}
	budget := newNodeBudget(r.nodeBudgetDuration())
	hasRep := false
	attemptsMade := 0
	// IPv6 字面量入口 + network.enable_ipv6=false：Mihomo 的 DisableIPv6 会把它当作
	// 「只能解析 IPv4」而返回 ip version error，拨号层再统一包装成 "dns resolve failed"，
	// 最终被归类成「域名解析失败（DNS 无结果）」。真因是配置限制且必然失败：
	// 这里在拨号前给出明确原因，同时省掉必然失败的重测与超时等待。
	skipDial := false
	if !r.cfg.Network.EnableIPv6 && isIPv6LiteralServer(entry.Server) {
		rep = deadReportKind(entry, msgIPv6Disabled, "network")
		rep.FailureReason = ReasonIPv6Disabled
		hasRep = true
		skipDial = true
		if trace != nil {
			trace.Stages = append(trace.Stages, debuglog.Stage{
				Name:   "第 1 次尝试 · 入口为 IPv6 字面量",
				OK:     false,
				Detail: fmt.Sprintf("server=%s，network.enable_ipv6=false，跳过拨号", entry.Server),
			})
		}
	}
	for attempt := 1; attempt <= maxAttempts && !skipDial; attempt++ {
		if ctx.Err() != nil {
			if !hasRep {
				rep = deadReportKind(entry, "任务已取消", "cancelled")
			}
			break
		}
		attemptsMade = attempt

		var curCountry string
		var curUnlock []debuglog.UnlockTraceLine
		cur := func() NodeReport {
			var rCur NodeReport
			rCur, curCountry, curUnlock = r.testSingleNodeAttempt(ctx, entry, attempt, maxAttempts, budget, trace)
			return rCur
		}()
		attemptsMade = max(attemptsMade, cur.Attempts)

		// 重测结果择优：任一次成功即认为节点可用；后续重测若因总预算耗尽停止，保留截断状态。
		// 注：cur.Alive 为 true 时本循环立即退出，不会再进入双成功分支。
		switch {
		case !hasRep:
			rep, hasRep = cur, true
			if trace != nil {
				trace.LandingIP = cur.LandingIP
				trace.LandingCountry = curCountry
				trace.Unlock = curUnlock
			}
		case cur.Alive && !rep.Alive:
			if !cur.Retried {
				cur.Retried, cur.RetryReason = rep.Retried, rep.RetryReason
			}
			rep = cur
			if trace != nil {
				trace.LandingIP = cur.LandingIP
				trace.LandingCountry = curCountry
				trace.Unlock = curUnlock
			}
		case !cur.Alive && !rep.Alive && (cur.FailureKind == "budget" || cur.Truncated):
			prevRetried, prevReason := rep.Retried, rep.RetryReason
			rep = cur
			if !rep.Retried {
				rep.Retried, rep.RetryReason = prevRetried, prevReason
			}
			if trace != nil {
				if cur.LandingIP != "" {
					trace.LandingIP = cur.LandingIP
				}
				if curCountry != "" {
					trace.LandingCountry = curCountry
				}
				if len(curUnlock) > 0 {
					trace.Unlock = curUnlock
				}
			}
		}

		if cur.Alive || attemptsMade >= maxAttempts {
			break
		}

		// 判断是否需要整节点重测（零带宽已在阶段 4 内部就地重测，不重跑延迟/落地/情报）
		// 预算截断（FailureKind=budget / Truncated）以及确定性解析/认证失败不重测。
		reason := ""
		if !cur.Alive && !isNonRetryableDeadError(cur) && r.cfg.Advanced.Retry.Enabled {
			reason = "不可达"
		}
		if reason == "" {
			break
		}
		if ctx.Err() != nil {
			break
		}
		if markRetryBudgetTruncated(&rep, budget, "整节点重测", trace, time.Now()) {
			break
		}
		// 重测前短暂退避，避开瞬时拥塞；退避期间取消则不记为已重测。
		backoffStart := time.Now()
		cancelled := false
		select {
		case <-ctx.Done():
			cancelled = true
		case <-time.After(time.Duration(attempt) * retryBackoffStep):
		}
		budget.settle(time.Since(backoffStart))
		if cancelled || ctx.Err() != nil {
			break
		}
		if markRetryBudgetTruncated(&rep, budget, "整节点重测", trace, backoffStart) {
			break
		}
		rep.Retried = true
		rep.RetryReason = reason
		if trace != nil {
			trace.Stages = append(trace.Stages, debuglog.Stage{
				Name:   fmt.Sprintf("第 %d 次尝试结论：%s → 触发自动重测", attempt, reason),
				OK:     false,
				Detail: cur.ErrorMsg,
			})
		}
	}

	if rep.FailureKind == "cancelled" && attemptsMade == 0 {
		rep.Attempts = 0
	} else {
		rep.Attempts = max(attemptsMade, 1)
	}
	return rep
}
