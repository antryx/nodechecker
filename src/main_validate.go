package main

import (
	"fmt"

	"github.com/antryx/nodechecker/internal/redact"
	"github.com/antryx/nodechecker/internal/validate"
)

// printValidation 以表格形式输出配置校验结果
func printValidation(res *validate.Result) int {
	fmt.Println("==================================================")
	fmt.Println(" 配置文件校验（静态检查，不拉取订阅内容）")
	fmt.Println("==================================================")

	if len(res.Summary) > 0 {
		fmt.Println()
		for _, line := range res.Summary {
			fmt.Printf("  · %s\n", redact.Text(line))
		}
	}

	errCount, warnCount, infoCount := res.Counts()
	fmt.Println()
	if len(res.Issues) == 0 {
		fmt.Println("[通过] 未发现任何问题，配置可以直接运行。")
		fmt.Println("==================================================")
		return 0
	}

	order := []validate.Level{validate.LevelError, validate.LevelWarn, validate.LevelInfo}
	mark := map[validate.Level]string{
		validate.LevelError: "[错误]",
		validate.LevelWarn:  "[警告]",
		validate.LevelInfo:  "[建议]",
	}
	for _, lv := range order {
		printed := false
		for _, is := range res.Issues {
			if is.Level != lv {
				continue
			}
			if !printed {
				fmt.Println()
				printed = true
			}
			fmt.Printf("%s %s\n", mark[is.Level], is.Field)
			fmt.Printf("       问题: %s\n", redact.Text(is.Problem))
			if is.Suggestion != "" {
				fmt.Printf("       建议: %s\n", is.Suggestion)
			}
		}
	}

	fmt.Println()
	fmt.Println("--------------------------------------------------")
	fmt.Printf(" 校验结果: 错误 %d 项 | 警告 %d 项 | 建议 %d 项\n", errCount, warnCount, infoCount)
	if errCount > 0 {
		fmt.Println(" 存在阻断性错误，请先修复后再运行检测。")
	} else if warnCount > 0 {
		fmt.Println(" 没有阻断性错误，可直接运行；建议关注上面的警告项。")
	} else {
		fmt.Println(" 配置健康，可以放心运行。")
	}
	fmt.Println("==================================================")
	return errCount
}

// shortSourceLabel 控制台展示用的来源名（长 URL 截断）
func shortSourceLabel(label string) string {
	if len([]rune(label)) <= 62 {
		return label
	}
	r := []rune(label)
	return string(r[:34]) + "…" + string(r[len(r)-20:])
}
