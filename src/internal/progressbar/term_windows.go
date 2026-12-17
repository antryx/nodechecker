//go:build windows

package progressbar

import (
	"syscall"
	"unsafe"
)

var (
	kernel32               = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleMode     = kernel32.NewProc("GetConsoleMode")
	procSetConsoleMode     = kernel32.NewProc("SetConsoleMode")
	procSetConsoleOutputCP = kernel32.NewProc("SetConsoleOutputCP")
	procGetConsoleOutputCP = kernel32.NewProc("GetConsoleOutputCP")
)

const enableVirtualTerminalProcessing = 0x0004

// initConsoleOutput 确保 Windows 交互控制台使用 UTF-8 代码页（不依赖是否开启彩色）
func initConsoleOutput() {
	if cp, _, _ := procGetConsoleOutputCP.Call(); cp != 65001 {
		_, _, _ = procSetConsoleOutputCP.Call(65001)
	}
}

// enableVirtualTerminal 为 Windows 10+ 控制台开启 ANSI 转义支持
func enableVirtualTerminal() bool {
	handle, err := syscall.GetStdHandle(syscall.STD_OUTPUT_HANDLE)
	if err != nil {
		return false
	}
	var mode uint32
	r, _, _ := procGetConsoleMode.Call(uintptr(handle), uintptr(unsafe.Pointer(&mode)))
	if r == 0 {
		return false
	}
	if mode&enableVirtualTerminalProcessing != 0 {
		return true
	}
	r, _, _ = procSetConsoleMode.Call(uintptr(handle), uintptr(mode|enableVirtualTerminalProcessing))
	return r != 0
}
