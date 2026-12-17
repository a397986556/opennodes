#!/usr/bin/env bash
# 一键推送脚本：使用你提供的 GitHub Personal Access Token（PAT）推送到 origin。
# 用法：
#   1) 在 GitHub → Settings → Developer settings → Personal access tokens → Tokens (classic)
#      生成勾选了 `repo` 权限的 token（公开仓库仅需 `public_repo` 也够，但建议 `repo`）。
#   2) 在终端执行： GITHUB_TOKEN=你的token bash push.sh
# 说明：token 仅通过命令行环境变量传入，不会写入本仓库任何文件。
set -euo pipefail

if [ -z "${GITHUB_TOKEN:-}" ]; then
  echo "错误：请先设置 GITHUB_TOKEN 环境变量。示例：GITHUB_TOKEN=xxxx bash push.sh" >&2
  exit 1
fi

# 将 token 临时嵌入远程 URL 进行本次推送（不保存到 git config）
PUSH_URL="https://a397986556:${GITHUB_TOKEN}@github.com/a397986556/opennodes.git"

echo "正在推送到 https://github.com/a397986556/opennodes ..."
git push "$PUSH_URL" main:main
echo "推送完成：https://github.com/a397986556/opennodes"
