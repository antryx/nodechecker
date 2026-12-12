package unlock

import (
	"testing"
	"time"
)

// TestGoSafeSendPanicStillDelivers 覆盖 R1：
// 子 goroutine panic 时，父 goroutine 必须仍然收到回传值（而不是永久阻塞在 <-ch 上），
// 且进程不能因为子 goroutine 的 panic 崩溃。
func TestGoSafeSendPanicStillDelivers(t *testing.T) {
	ch := make(chan int, 1)
	goSafeSend(ch, -1, func() int {
		panic("渲染第三方页面时越界")
	})
	select {
	case got := <-ch:
		if got != -1 {
			t.Fatalf("zero value not delivered on panic: %d", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("receiver would block forever: panic path must still send exactly once")
	}
}

// TestGoSafeSendNormalValue 正常路径不得被 recover 包装影响。
func TestGoSafeSendNormalValue(t *testing.T) {
	ch := make(chan string, 1)
	goSafeSend(ch, "", func() string { return "ok" })
	select {
	case got := <-ch:
		if got != "ok" {
			t.Fatalf("got %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout")
	}
}

// TestGoSafeRecoversPanic 普通子任务 panic 后进程应继续存活。
func TestGoSafeRecoversPanic(t *testing.T) {
	done := make(chan struct{})
	goSafe(func() {
		defer close(done)
		panic("解析器 nil map 写入")
	})
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for panicking task to finish")
	}
}
