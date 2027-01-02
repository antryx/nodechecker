package unlock

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"time"
)

type torExitListState struct {
	mu        sync.Mutex
	loaded    bool
	addrs     map[netip.Addr]struct{}
	expiresAt time.Time
	inflight  chan struct{}
}

var torExitCache torExitListState

func resetTorExitListCache() {
	torExitCache.mu.Lock()
	torExitCache.loaded = false
	torExitCache.addrs = nil
	torExitCache.expiresAt = time.Time{}
	torExitCache.mu.Unlock()
}

type ipProfileRetryKey struct{}

func withIPProfileRetries(ctx, from context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if from != nil {
		if retries, ok := from.Value(ipProfileRetryKey{}).(int); ok {
			return context.WithValue(ctx, ipProfileRetryKey{}, retries)
		}
	}
	return ctx
}

func (e *SharedEnv) getOrFetchIPProfile(ctx context.Context) *IPProfile {
	return e.getOrFetchIPProfileWithRetries(ctx, 0)
}

func (e *SharedEnv) getOrFetchIPProfileWithRetries(ctx context.Context, retries int) *IPProfile {
	retries = normalizeUnlockRetries(retries)
	emptyProfile := func() *IPProfile {
		return &IPProfile{
			IP:             strings.TrimSpace(e.LandingIP),
			LandingCountry: strings.ToUpper(strings.TrimSpace(e.LandingCountry)),
			FraudScore:     -1,
			Attribution:    "-",
			PrimaryType:    "-",
		}
	}
	if (ctx != nil && ctx.Err() != nil) || (e.RootCtx != nil && e.RootCtx.Err() != nil) {
		return emptyProfile()
	}

	for {
		e.ipProfileMu.Lock()
		if e.ipProfileData != nil {
			prof := e.ipProfileData
			e.ipProfileMu.Unlock()
			return prof
		}
		if pending := e.ipProfilePending; pending != nil {
			e.ipProfileMu.Unlock()
			select {
			case <-pending:
				continue
			case <-ctx.Done():
				return emptyProfile()
			}
		}
		pending := make(chan struct{})
		e.ipProfilePending = pending
		e.ipProfileMu.Unlock()

		fetchCtx := ctx
		if fetchCtx == nil {
			fetchCtx = context.Background()
		}
		releaseFetchCtx := func() {}
		if e.RootCtx != nil {
			// 同时受单次尝试超时（ctx）与整轮取消（RootCtx）约束，不能用 RootCtx 覆盖单次超时。
			c, cancel := context.WithCancel(fetchCtx)
			stop := context.AfterFunc(e.RootCtx, cancel)
			releaseFetchCtx = func() { stop(); cancel() }
			fetchCtx = c
		}

		var prof *IPProfile
		timedOut := false
		cacheKey := ipProfileCacheKey(e.LandingIP, e.LandingCountry)
		if e.LandingIP != "" {
			var (
				entry  *cachedIPProfile
				loaded bool
			)
			if existing, ok := ipProfileCache.Load(cacheKey); ok {
				entry, loaded = existing.(*cachedIPProfile), true
			} else if ipProfileCacheCount.Load() < maxIPCacheEntries {
				cand := &cachedIPProfile{done: make(chan struct{})}
				actual, wasLoaded := ipProfileCache.LoadOrStore(cacheKey, cand)
				entry, loaded = actual.(*cachedIPProfile), wasLoaded
				if !wasLoaded {
					ipProfileCacheCount.Add(1)
				}
			}
			if entry != nil {
				deleteProfile := func() {
					if ipProfileCache.CompareAndDelete(cacheKey, entry) {
						ipProfileCacheCount.Add(-1)
					}
				}
				if !loaded {
					go func() {
						// close 必须无条件执行：一旦 panic 跳过它，同出口的后续节点会一直等到自己的
						// 上下文超时才继续（表现为「卡住」而不是崩溃，更难排查）。
						defer close(entry.done)
						defer func() {
							if recovered := recover(); recovered != nil {
								deleteProfile()
								reportSubtaskPanic(recovered)
							}
						}()
						shared := e.RootCtx
						if shared == nil {
							shared = context.Background()
						}
						qctx, cancel := context.WithTimeout(shared, ipProfileBudget)
						defer cancel()
						entry.profile = e.buildIPProfileWithRetries(qctx, retries)
						if entry.profile == nil || errors.Is(qctx.Err(), context.Canceled) || errors.Is(qctx.Err(), context.DeadlineExceeded) || entry.profile.transportAborted {
							// 发起节点的 unlockCtx 取消、传输中止或任何数据源超时时，绝不把残缺画像固化到进程缓存，
							// 也不交给仍在等待的兄弟节点，由兄弟节点使用自身健康连接重新拉取。
							entry.profile = nil
							deleteProfile()
						} else if !cacheableIPProfile(entry.profile) {
							// 缺少长期归属证据时只逐出共享缓存；当前调用仍可拿到这份
							// 半残诊断，避免把“未缓存”误改成“本次结果无效”。
							deleteProfile()
						}
					}()
				}
				select {
				case <-entry.done:
					if fetchCtx.Err() != nil {
						timedOut = true
					} else if entry.profile != nil && (!loaded || !entry.profile.incomplete) {
						// 领衔者可以保留本次半残诊断供同一节点复用；已经加入同一
						// singleflight 的兄弟节点不能拿到它，必须各自重拉。
						prof = entry.profile
					} else if !loaded {
						// 领跑者自身已中止/失败，避免在同一条已损坏的传输上立刻重跑
						prof = emptyProfile()
					}
				case <-fetchCtx.Done():
					timedOut = true
				}
			}
		}
		if timedOut {
			prof = emptyProfile()
		} else if prof == nil {
			prof = e.buildIPProfileWithRetries(fetchCtx, retries)
		}

		e.ipProfileMu.Lock()
		// A completed profile (including a source conflict or a partial diagnosis)
		// is reusable by the other columns of this node. Transport aborts are not
		// complete observations and must be retried on the next call.
		if !timedOut && fetchCtx.Err() == nil && cacheableNodeIPProfile(prof) {
			e.ipProfileData = prof
		}
		e.ipProfilePending = nil
		close(pending)
		e.ipProfileMu.Unlock()
		releaseFetchCtx()
		return prof
	}
}
