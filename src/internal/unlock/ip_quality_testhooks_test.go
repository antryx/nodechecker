package unlock

import "time"

// resetTorExitListCache 清空 Tor 出口列表缓存，仅供测试使用（生产代码不调用）。
func resetTorExitListCache() {
	torExitCache.mu.Lock()
	torExitCache.loaded = false
	torExitCache.addrs = nil
	torExitCache.expiresAt = time.Time{}
	torExitCache.mu.Unlock()
}

