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

// enableVirtualTerminal 为 Windows 10+ 控制台开启 ANSI 转义支持，并确保输出代码页为 UTF-8（中文与 √ × 不乱码）
func enableVirtualTerminal() bool {
	// 代码页 65001 = UTF-8，避免中文节点名在进度条里变成问号
	if cp, _, _ := procGetConsoleOutputCP.Call(); cp != 65001 {
		_, _, _ = procSetConsoleOutputCP.Call(65001)
	}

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
