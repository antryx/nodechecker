//go:build !windows

package progressbar

import (
	"os"
	"strings"
)

// initConsoleOutput 非 Windows 平台无需调整控制台代码页
func initConsoleOutput() {}

// enableVirtualTerminal 非 Windows 平台默认支持 ANSI，只需确认终端未声明为哑终端
func enableVirtualTerminal() bool {
	term := strings.ToLower(os.Getenv("TERM"))
	return term != "" && term != "dumb"
}
