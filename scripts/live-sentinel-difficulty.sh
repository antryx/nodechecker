#!/usr/bin/env bash
# 第五轮探测：取 sentinel prepare 的 proofofwork.difficulty 真实取值分布。
set -u
go build -o /tmp/probe5 ./cmd/probe5 || { echo BUILD_FAILED; exit 1; }
/tmp/probe5 2>&1 | head -c 400000
