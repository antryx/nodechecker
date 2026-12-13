#!/usr/bin/env bash
# 第六轮探测：判定 difficulty 是「按节点分级」还是「每次请求随机」。
set -u
go build -o /tmp/probe6 ./cmd/probe6 || { echo BUILD_FAILED; exit 1; }
/tmp/probe6 2>&1 | head -c 400000
