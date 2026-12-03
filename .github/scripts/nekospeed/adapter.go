// Comparison-only adapter: call original checkers without latency/speed.
package unlock

import (
    "context"
    "nekospeed/internal/model"
)

type debugNodeKey struct{}
func WithDebugNode(ctx context.Context, index int) context.Context {
    return context.WithValue(ctx, debugNodeKey{}, index)
}

// Steam is not a media/AI unlock check and is omitted. TikTok exists upstream
// but is absent from mediaCheckers; call the unchanged function explicitly.
func RunMediaComparison(ctx context.Context, d model.Dialer) []model.UnlockResult {
    var list []Checker
    for _, c := range mediaCheckers {
        if c.Platform() != "steam" { list = append(list, c) }
    }
    list = append(list, checkerFunc{"tiktok", checkTikTok})
    return runAll(ctx, d, list)
}
