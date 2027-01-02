// Package validate 实现 `-validate`：在不发起任何网络请求的前提下静态检查 config.yaml，
// 把「跑到一半才报错」的问题（平台 ID 拼错、文件不存在、URL 写错、并发值越界、YAML 未知字段…）
// 提前统一列出，并给出可执行的修正建议。
package validate

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/antryx/nodechecker/internal/config"
	"gopkg.in/yaml.v3"
)

// Level 问题级别
type Level int

const (
	LevelError Level = iota // 会导致运行失败或结果不可信，必须修复
	LevelWarn               // 能跑但很可能不是你想要的效果
	LevelInfo               // 优化建议
)

// String 供测试及调试以 %s / %v 打印可读级别（go vet printf 检查依赖此方法）。
func (l Level) String() string {
	switch l {
	case LevelError:
		return "错误"
	case LevelWarn:
		return "警告"
	default:
		return "建议"
	}
}

// Issue 单条校验结果
type Issue struct {
	Level      Level
	Field      string
	Problem    string
	Suggestion string
}

// Result 校验汇总
type Result struct {
	Issues  []Issue
	Summary []string
}

func (r *Result) add(level Level, field, problem, suggestion string) {
	r.Issues = append(r.Issues, Issue{Level: level, Field: field, Problem: problem, Suggestion: suggestion})
}

// Counts 按级别统计
func (r *Result) Counts() (errCount, warnCount, infoCount int) {
	for _, is := range r.Issues {
		switch is.Level {
		case LevelError:
			errCount++
		case LevelWarn:
			warnCount++
		default:
			infoCount++
		}
	}
	return
}

// OK 是否存在阻断性错误
func (r *Result) OK() bool {
	e, _, _ := r.Counts()
	return e == 0
}

// ConfigWith 校验指定配置文件，并在语义校验前应用运行时使用的命令行覆盖项。
// applyOverrides 只应修改配置，不应发起网络请求或执行其他运行时副作用。
func ConfigWith(path string, applyOverrides func(*config.Config)) *Result {
	res := &Result{}

	info, err := os.Stat(path)
	if err != nil {
		res.add(LevelError, "config", fmt.Sprintf("配置文件 %s 不存在或不可读: %v", path, err),
			"确认文件名与路径；程序会优先在当前目录查找 config.yaml，其次在 exe 同级目录查找。也可以用 -c 显式指定")
		return res
	}
	if info.IsDir() {
		res.add(LevelError, "config", fmt.Sprintf("指定的路径 %s 是一个目录，不是 config.yaml 文件", path), "请用 -c 指向具体的 .yaml 文件")
		return res
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		res.add(LevelError, "config", fmt.Sprintf("读取配置文件失败: %v", err), "检查文件是否被其他程序占用、是否有读取权限")
		return res
	}
	text := string(raw)
	if strings.Contains(text, "\u00a0") {
		res.add(LevelWarn, "config", "文件中存在不换行空格（NBSP，常见于从网页/微信复制的内容）",
			"请重新输入该处内容，NBSP 会让 YAML 解析出的值带上隐藏字符，导致 URL 或平台 ID 匹配失败")
	}

	// 1) 结构体严格解析：捕获未知字段（多为拼写错误，且默认会被静默忽略）
	var probe config.Config
	dec := yaml.NewDecoder(strings.NewReader(text))
	dec.KnownFields(true)
	if err := dec.Decode(&probe); err != nil && err != io.EOF {
		msg := err.Error()
		if strings.Contains(msg, "field") && strings.Contains(msg, "not found") {
			res.add(LevelError, "config", fmt.Sprintf("存在未知或拼写错误的配置项: %s", msg),
				"对照 config.yaml 注释检查字段名（大小写与下划线都必须一致），或删除该字段使用默认值")
		} else if strings.Contains(strings.ToLower(msg), "tab") {
			res.add(LevelError, "config", fmt.Sprintf("YAML 缩进含制表符（Tab）导致解析失败: %s", msg),
				"YAML 规范禁止用 Tab 缩进，请仅把对应缩进位置的 Tab 替换为 2 个空格")
		} else {
			res.add(LevelError, "config", fmt.Sprintf("YAML 语法解析失败: %s", msg),
				"常见原因：缩进层级不一致、冒号后缺少空格、值里含未加引号的 # 或 :、中文引号。可用在线 YAML 校验器辅助排查")
		}
	}

	cfg, loadErr := config.LoadBytes(raw)
	if loadErr != nil {
		res.add(LevelError, "config", fmt.Sprintf("加载配置失败: %v", loadErr), "先修复上面的 YAML 语法/字段问题")
		return res
	}
	if applyOverrides != nil {
		applyOverrides(cfg)
	}

	// 原始负值会被 Load.Normalize 静默修正；展示最终值时要包含 CLI 覆盖。
	checkNormalizedNegativeValues(res, &probe, cfg)

	// 规范化前的原值用于提示实际截断，运行时仍保持上限 3。
	if probe.Advanced.Retry.MaxAttempts > 3 {
		res.add(LevelWarn, "advanced.retry.max_attempts", fmt.Sprintf("尝试次数 %d 超过上限", probe.Advanced.Retry.MaxAttempts), "程序将按 3 次执行；建议设为 2")
	}
	// 同理：latency.samples 超上限会被 Normalize 截断，提示时用原始值。
	if probe.Latency.Samples > config.MaxLatencySamples {
		res.add(LevelWarn, "latency.samples", fmt.Sprintf("延迟采样次数 %d 超过上限", probe.Latency.Samples),
			fmt.Sprintf("程序将按 %d 次执行；2~3 次已足够压制抖动，再多只是让每个节点多一次握手", config.MaxLatencySamples))
	}
	checkInputs(res, cfg)
	checkNetwork(res, cfg)
	checkLatency(res, cfg)
	checkSpeed(res, cfg)
	checkUnlock(res, cfg)
	checkOutput(res, cfg)
	checkAdvanced(res, cfg)
	checkProxyEnv(res)

	res.Summary = append(res.Summary,
		fmt.Sprintf("节点来源：订阅 %d 个 / 本地文件 %d 个 / 手动粘贴 %d 条",
			len(cfg.Inputs.Subscriptions), len(cfg.Inputs.LocalFiles), len(cfg.Inputs.ManualNodes)),
		fmt.Sprintf("IP 情报检测：%s（实际生效 %d 项）", onOff(cfg.Unlock.Enabled), activePlatformCount(cfg)),
		fmt.Sprintf("带宽测速：%s（每次尝试单地址预算 %d MB，换源与重测另计）", onOff(cfg.SpeedTest.Enabled), cfg.SpeedTest.DownloadMB),
		fmt.Sprintf("失败自动重测：%s（最多 %d 次尝试）", onOff(cfg.Advanced.Retry.Enabled), max(cfg.Advanced.Retry.MaxAttempts, 1)),
		fmt.Sprintf("诊断日志：%s（目录 %s）", onOff(cfg.Advanced.Logs.Enabled), cfg.Advanced.Logs.Dir),
		fmt.Sprintf("详细诊断：%s（逐节点链路 + 失败明细）", onOff(cfg.Advanced.Debug)),
		"导出模式：始终按来源拆分为独立 CSV",
	)
	return res
}

// 仅提示负值：零值可能有约定含义（例如 node_timeout_sec=0 表示不限时）。
// 不更改运行时的回退策略，也不将本提示作为阻断性错误。
func checkNormalizedNegativeValues(res *Result, raw, effective *config.Config) {
	values := []struct {
		field          string
		raw, effective int
	}{
		{"inputs.sub_timeout_sec", raw.Inputs.SubTimeoutSec, effective.Inputs.SubTimeoutSec},
		{"network.concurrent", raw.Network.Concurrent, effective.Network.Concurrent},
		{"network.speed_concurrent", raw.Network.SpeedConcurrent, effective.Network.SpeedConcurrent},
		{"network.node_timeout_sec", raw.Network.NodeTimeoutSec, effective.Network.NodeTimeoutSec},
		{"latency.timeout_ms", raw.Latency.TimeoutMS, effective.Latency.TimeoutMS},
		{"latency.samples", raw.Latency.Samples, effective.Latency.Samples},
		{"speedtest.download_mb", raw.SpeedTest.DownloadMB, effective.SpeedTest.DownloadMB},
		{"speedtest.timeout_sec", raw.SpeedTest.TimeoutSec, effective.SpeedTest.TimeoutSec},
		{"speedtest.streams", raw.SpeedTest.Streams, effective.SpeedTest.Streams},
		{"unlock.concurrent", raw.Unlock.Concurrent, effective.Unlock.Concurrent},
		{"unlock.timeout_sec", raw.Unlock.TimeoutSec, effective.Unlock.TimeoutSec},
		{"unlock.retries", raw.Unlock.Retries, effective.Unlock.Retries},
		{"advanced.retry.max_attempts", raw.Advanced.Retry.MaxAttempts, effective.Advanced.Retry.MaxAttempts},
	}
	for _, v := range values {
		if v.raw < 0 {
			res.add(LevelWarn, v.field, fmt.Sprintf("配置文件中的负值 %d 会被规范化；当前实际值为 %d（含命令行覆盖）", v.raw, v.effective), "确认配置是否为笔误；需要时改为有效值")
		}
	}
}
