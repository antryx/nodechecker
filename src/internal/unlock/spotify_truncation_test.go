package unlock

import (
	"context"
	"strings"
	"testing"
	"time"
)

// TestSpotifyTruncatedPageNeverUnlocks 覆盖 B3：
// 网页读满上限被截断时，被裁掉的尾部可能正是地区拒绝提示或身份标志，
// 因此不能据「没找到拒绝文案」放行——必须降级为不确定，并带上可诊断原因。
func TestSpotifyTruncatedPageNeverUnlocks(t *testing.T) {
	routes := spotHealthyRoutes("US")
	// 正常身份页面 + 大量填充，使正文越过 maxSpotifyWebBody 被截断
	routes["www.spotify.com /us/premium/"] = spotRoute{
		body: spotPremHTML("US") + strings.Repeat("<div>filler</div>", maxSpotifyWebBody/8),
	}
	env, closeFn := newSpotifyTestEnv(t, "US", routes)
	defer closeFn()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	got := detectSpotify(ctx, env)

	if got.Status == StatusUnlocked {
		t.Fatalf("truncated spotify page must not be reported unlocked: %+v", got)
	}
	if got.Reason != "spotify_truncated" {
		t.Errorf("reason = %q, want spotify_truncated", got.Reason)
	}
	// 不确定结论的说明放在 Evidence / Err（Note 只放地区限定修饰，如「无会员」）
	if !strings.Contains(got.Evidence, "截断") {
		t.Errorf("evidence should explain truncation, got %q", got.Evidence)
	}
	if got.Err == nil || !strings.Contains(got.Err.Error(), "截断") {
		t.Errorf("err should explain truncation, got %v", got.Err)
	}
}

// TestSpotifyCompletePageStillUnlocks 对照组：未截断的同等页面仍应照常放行，
// 确保上面的降级只针对「真的读不完」，不是把所有网页都判成不确定。
func TestSpotifyCompletePageStillUnlocks(t *testing.T) {
	env, closeFn := newSpotifyTestEnv(t, "US", spotHealthyRoutes("US"))
	defer closeFn()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	got := detectSpotify(ctx, env)
	if got.Status != StatusUnlocked {
		t.Fatalf("complete page should unlock: %+v", got)
	}
}
