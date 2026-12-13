#!/usr/bin/env bash
# 在 Actions 上跑第二轮独立探测：验证 api.openai.com 判到 SA/不同出口时，OpenAI API 是否真的异常。
# 全部节点、匿名、只读探测；假 key 仅用于区分「401 缺鉴权」与「403 地区封锁」，不构成鉴权尝试。
set -u
go build -o /tmp/probe2 ./cmd/probe2 || { echo BUILD_FAILED; exit 1; }
/tmp/probe2 2>&1 | head -c 400000
