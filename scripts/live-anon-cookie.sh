#!/usr/bin/env bash
# 第四轮探测：验证带 Cookie 走完首页/会话后 /backend-anon/* 是否可通。
# 全部匿名、只读。
set -u
go build -o /tmp/probe4 ./cmd/probe4 || { echo BUILD_FAILED; exit 1; }
/tmp/probe4 2>&1 | head -c 400000
