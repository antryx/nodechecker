package unlock

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func TestB5ChatGPTHomeFallbackTimeoutKeepsTimeoutReason(t *testing.T) {
	routes := chatGPTOKRoutes()
	routes["chatgpt.com/api/auth/session"] = chatGPTRoute{code: http.StatusOK, body: "endpoint drift"}
	homeStarted := make(chan struct{}, 1)
	env, cleanup := newChatGPTRouteEnv(t, routes, nil, func(r *http.Request) {
		if r.Host == "chatgpt.com" && r.URL.Path == "/" {
			homeStarted <- struct{}{}
			<-r.Context().Done()
		}
	})
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 1400*time.Millisecond)
	defer cancel()
	got := env.probeChatGPTWeb(ctx)
	if got.reason != "session_timeout" || got.err == nil {
		t.Fatalf("home fallback timeout was misclassified: %+v", got)
	}
	select {
	case <-homeStarted:
	default:
		t.Fatal("test did not reach the home fallback request")
	}
}
