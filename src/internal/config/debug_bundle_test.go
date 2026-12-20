package config

import (
	"path/filepath"
	"testing"
)

// TestNormalizeDebugBundleExpands 锁住「详细诊断」总开关的展开规则：
// advanced.debug 等价于命令行 -debug，展开成崩溃日志 + 失败明细 + 内核日志三个具体开关。
func TestNormalizeDebugBundleExpands(t *testing.T) {
	t.Run("关闭时不改动其它开关", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Advanced.Debug = false
		cfg.Advanced.Logs.Enabled = false
		cfg.Advanced.DebugKeepMihomoLogs = false
		cfg.Normalize()
		if cfg.Advanced.Logs.Enabled || cfg.Advanced.DebugKeepMihomoLogs {
			t.Fatalf("debug=false must not touch sub switches: %+v", cfg.Advanced)
		}
	})

	t.Run("开启时展开三项", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Advanced.Debug = true
		cfg.Advanced.Logs.Enabled = false
		cfg.Advanced.Logs.CapturePanic = false
		cfg.Advanced.Logs.CaptureNodeError = false
		cfg.Advanced.DebugKeepMihomoLogs = false
		cfg.Normalize()
		if !cfg.Advanced.Logs.Enabled || !cfg.Advanced.Logs.CapturePanic || !cfg.Advanced.Logs.CaptureNodeError || !cfg.Advanced.DebugKeepMihomoLogs {
			t.Fatalf("debug=true must expand to crash log + node error + kernel logs: %+v", cfg.Advanced.Logs)
		}
	})

	t.Run("幂等", func(t *testing.T) {
		cfg := DefaultConfig()
		cfg.Advanced.Debug = true
		cfg.Normalize()
		first := cfg.Advanced
		cfg.Normalize()
		if cfg.Advanced != first {
			t.Fatalf("Normalize must be idempotent: %+v vs %+v", first, cfg.Advanced)
		}
	})

	t.Run("yaml 键可解析", func(t *testing.T) {
		cfg, err := Load(filepath.Join("..", "..", "..", "config.yaml"))
		if err != nil {
			t.Fatalf("load repo config.yaml: %v", err)
		}
		if cfg.Advanced.Debug {
			t.Fatal("仓库示例配置不应默认开启详细诊断")
		}
	})
}
