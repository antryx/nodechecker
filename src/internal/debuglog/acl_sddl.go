package debuglog

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/antryx/nodechecker/internal/redact"
)

const (
	sidLocalSystem    = "S-1-5-18"
	sidAdministrators = "S-1-5-32-544"
)

// restrictedDirSDDL 构造仅允许 SYSTEM、Administrators 与当前用户完全控制的受保护 DACL（断开父目录继承）。
func restrictedDirSDDL(userSID string) (string, error) {
	sid := strings.TrimSpace(userSID)
	if !isValidSIDString(sid) {
		return "", fmt.Errorf("无效的用户 SID: %q", sid)
	}
	var b strings.Builder
	b.WriteString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if sid != sidLocalSystem && sid != sidAdministrators {
		b.WriteString("(A;OICI;FA;;;")
		b.WriteString(sid)
		b.WriteByte(')')
	}
	return b.String(), nil
}

func isValidSIDString(sid string) bool {
	if !strings.HasPrefix(sid, "S-") {
		return false
	}
	parts := strings.Split(sid[2:], "-")
	if len(parts) < 2 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
		}
	}
	return true
}

func warnIfACLError(path string, err error) {
	if err == nil {
		return
	}
	fmt.Fprintf(os.Stderr, "[警告] 收紧日志目录权限失败（%s）: %s\n", redact.Text(filepath.Base(path)), redact.Text(err.Error()))
}
