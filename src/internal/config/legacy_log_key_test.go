package config

import "testing"

// advanced.crash_log 已更名为 advanced.logs，但旧键必须继续生效：
// 否则旧用户的「开启诊断日志 / 自定义目录」会被 yaml 宽松解析静默吞掉，
// 表现成「我明明开了，日志却没写」——这正是改名时最该防的失败方式。
func TestLegacyCrashLogKeyIsAdopted(t *testing.T) {
	t.Run("只写旧键：值生效且默认值不被冲掉", func(t *testing.T) {
		cfg, err := LoadBytes([]byte("advanced:\n  crash_log:\n    enabled: true\n    dir: old-logs\n"))
		if err != nil {
			t.Fatalf("LoadBytes: %v", err)
		}
		if !cfg.LegacyLogKeyUsed {
			t.Fatal("应标记为使用了旧键")
		}
		if !cfg.Advanced.Logs.Enabled || cfg.Advanced.Logs.Dir != "old-logs" {
			t.Fatalf("旧键未生效: %+v", cfg.Advanced.Logs)
		}
		// 旧键没有写的字段必须保持 DefaultConfig 的默认值
		def := DefaultConfig().Advanced.Logs
		if cfg.Advanced.Logs.CapturePanic != def.CapturePanic || cfg.Advanced.Logs.CaptureNodeError != def.CaptureNodeError {
			t.Fatalf("未显式写出的字段应保持默认 true: %+v", cfg.Advanced.Logs)
		}
	})

	t.Run("旧键显式写 false 也要生效", func(t *testing.T) {
		cfg, err := LoadBytes([]byte("advanced:\n  crash_log:\n    capture_node_error: false\n"))
		if err != nil {
			t.Fatalf("LoadBytes: %v", err)
		}
		if cfg.Advanced.Logs.CaptureNodeError {
			t.Fatal("显式 false 被忽略了")
		}
	})

	t.Run("新旧都写：以新键为准但仍提示", func(t *testing.T) {
		cfg, err := LoadBytes([]byte("advanced:\n  crash_log:\n    enabled: true\n    dir: old-logs\n  logs:\n    enabled: false\n"))
		if err != nil {
			t.Fatalf("LoadBytes: %v", err)
		}
		if !cfg.LegacyLogKeyUsed {
			t.Fatal("两个键同时存在时应提示迁移")
		}
		if cfg.Advanced.Logs.Enabled || cfg.Advanced.Logs.Dir == "old-logs" {
			t.Fatalf("新键应整体优先: %+v", cfg.Advanced.Logs)
		}
	})

	t.Run("只写新键：不提示", func(t *testing.T) {
		cfg, err := LoadBytes([]byte("advanced:\n  logs:\n    enabled: true\n"))
		if err != nil {
			t.Fatalf("LoadBytes: %v", err)
		}
		if cfg.LegacyLogKeyUsed {
			t.Fatal("只有新键时不应提示迁移")
		}
		if !cfg.Advanced.Logs.Enabled {
			t.Fatal("新键未生效")
		}
	})

	t.Run("都不写：默认值 + 不提示", func(t *testing.T) {
		cfg, err := LoadBytes([]byte("network:\n  concurrent: 8\n"))
		if err != nil {
			t.Fatalf("LoadBytes: %v", err)
		}
		if cfg.LegacyLogKeyUsed {
			t.Fatal("没写任何日志键时不应提示")
		}
		def := DefaultConfig().Advanced.Logs
		if cfg.Advanced.Logs != def {
			t.Fatalf("默认值被改写: %+v vs %+v", cfg.Advanced.Logs, def)
		}
	})
}
