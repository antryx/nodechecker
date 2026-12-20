package validate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 旧键 advanced.crash_log 仍生效，但 -validate 要主动提示改名，
// 免得用户升级半年后才发现自己一直在写一个「将来会消失」的键。
func TestLegacyCrashLogKeyWarns(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yaml")
	body := "inputs:\n  subscriptions: []\nadvanced:\n  crash_log:\n    enabled: true\n"
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	res := Config(p)
	is := findIssue(res.Issues, "advanced.crash_log")
	if is == nil {
		t.Fatalf("旧键未给出迁移提示: %+v", res.Issues)
	}
	if is.Level != LevelWarn {
		t.Fatalf("迁移提示应为警告级别，实际 %s", is.Level)
	}
	if !strings.Contains(is.Problem, "advanced.logs") {
		t.Fatalf("提示里应写明新键名: %s", is.Problem)
	}
	// 旧键本身仍然要生效（值被采纳），不能因为提示而丢掉设置
	if !strings.Contains(strings.Join(res.Summary, "\n"), "诊断日志：开启") {
		t.Fatalf("旧键的值应被采纳: %v", res.Summary)
	}
}
