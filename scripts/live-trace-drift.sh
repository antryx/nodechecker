#!/usr/bin/env bash
# 第三轮探测：量化同一节点多次连接时出口 IP / loc 的漂移程度。
# 只做 cdn-cgi/trace 采样，不碰业务端点。
set -u
go build -o /tmp/probe3 ./cmd/probe3 || { echo BUILD_FAILED; exit 1; }
/tmp/probe3 2>&1 | head -c 400000
