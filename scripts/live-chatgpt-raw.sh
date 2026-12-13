#!/usr/bin/env bash
# 在 Actions 上跑独立探测：逐节点直接请求 ChatGPT 相关端点，打印原始响应。
# 全部节点、匿名、只读探测，不发真实对话、不涉及账号。
set -u
go build -o /tmp/nc . || { echo BUILD_FAILED; exit 1; }
# probe_chatgpt_nodes.go 是独立 main（//go:build ignore），单独编译
go run ../scripts/probe_chatgpt_nodes.go 2>&1 | head -c 400000
