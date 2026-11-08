#!/usr/bin/env bash
# 日志样本采集脚本 —— 支撑 docs/log-sources-survey.md 的实测回填
#
# 用法（在靶机上执行，如 Kali 192.168.96.128）：
#     bash scripts/collect_log_samples.sh [输出目录]
#
# 安全约束（对应契约铁律 3：对被巡检系统只读）：
#   * 只做 head / stat / wc 与「把前 N 行拷到输出目录」，不写、不改、不删任何源文件
#   * 不调用 sudo；权限不足的文件只记录状态，脚本继续跑
#   * 不做 in-place 修改，不删除输出目录已有内容

set -uo pipefail

OUT="${1:-samples}"
LIMIT="${LIMIT:-200}"
mkdir -p "$OUT"

MANIFEST="$OUT/manifest.txt"
: > "$MANIFEST"

# 目标文件清单：与调研表编号一一对应，方便回填
TARGETS=(
  "L-01 /var/log/auth.log"
  "L-02 /var/log/secure"
  "L-03 /var/log/audit/audit.log"
  "L-04 /var/log/syslog"
  "L-04 /var/log/messages"
  "L-05 /var/log/kern.log"
  "L-06 /var/log/ufw.log"
  "L-07 /var/log/cron"
  "L-08 /var/log/sudo.log"
  "L-09 /var/log/dpkg.log"
  "L-09 /var/log/apt/history.log"
  "L-10 /var/log/nginx/access.log"
  "L-11 /var/log/nginx/error.log"
  "L-12 /var/log/apache2/access.log"
  "L-13 /var/log/mysql/error.log"
  "L-14 /var/lib/docker/containers"
)

printf '%-6s %-44s %-10s %-10s %-8s %s\n' "编号" "路径" "存在" "可读" "大小" "编码猜测" >> "$MANIFEST"
printf '%.0s-' {1..100} >> "$MANIFEST"
printf '\n' >> "$MANIFEST"

guess_encoding() {
  # 用 file(1) 的判定结果做粗猜；没有 file 命令就返回 unknown
  local path="$1"
  if command -v file >/dev/null 2>&1; then
    file -b --mime-encoding "$path" 2>/dev/null || echo unknown
  else
    echo unknown
  fi
}

for entry in "${TARGETS[@]}"; do
  id="${entry%% *}"
  path="${entry#* }"

  if [ ! -e "$path" ]; then
    printf '%-6s %-44s %-10s %-10s %-8s %s\n' "$id" "$path" "否" "-" "-" "-" >> "$MANIFEST"
    continue
  fi

  if [ -d "$path" ]; then
    # 目录型（如 docker 容器日志）：只取一层，最多 3 个文件
    n=0
    while IFS= read -r f; do
      [ "$n" -ge 3 ] && break
      name=$(basename "$f")
      head -n "$LIMIT" "$f" > "$OUT/${id}_${name}.head" 2>/dev/null \
        && printf '%-6s %-44s %-10s %-10s %-8s %s\n' "$id" "$f" "是" "是" "$(stat -c%s "$f")" "$(guess_encoding "$f")" >> "$MANIFEST" \
        || printf '%-6s %-44s %-10s %-10s %-8s %s\n' "$id" "$f" "是" "否" "-" "-" >> "$MANIFEST"
      n=$((n + 1))
    done < <(find "$path" -maxdepth 2 -type f -name '*.log' 2>/dev/null | head -3)
    continue
  fi

  name=$(echo "$path" | tr '/' '_' | sed 's/^_//')
  if head -n "$LIMIT" "$path" > "$OUT/${id}_${name}.head" 2>/dev/null; then
    printf '%-6s %-44s %-10s %-10s %-8s %s\n' "$id" "$path" "是" "是" "$(stat -c%s "$path")" "$(guess_encoding "$path")" >> "$MANIFEST"
  else
    printf '%-6s %-44s %-10s %-10s %-8s %s\n' "$id" "$path" "是" "否" "$(stat -c%s "$path" 2>/dev/null || echo '?')" "-" >> "$MANIFEST"
  fi
done

# 二进制日志单独标注：这些不能按行读（调研表 2.1 节）
{
  echo
  echo "## 二进制日志（不可按行读，仅记录状态）"
  for p in /var/log/wtmp /var/log/btmp /var/log/lastlog; do
    if [ -e "$p" ]; then
      printf '%s  size=%s  encoding=%s\n' "$p" "$(stat -c%s "$p")" "$(guess_encoding "$p")"
    else
      printf '%s  不存在\n' "$p"
    fi
  done
  echo
  echo "## journald"
  if command -v journalctl >/dev/null 2>&1; then
    echo "journalctl 可用；导出样例：journalctl -n 50 -o short-iso > $OUT/journal_short.head"
    journalctl -n 50 -o short-iso > "$OUT/journal_short.head" 2>/dev/null || echo "（当前账号无权读 journal，属预期）"
  else
    echo "journalctl 不可用"
  fi
  echo
  echo "## 轮转现状（logrotate 实际配置）"
  for d in /etc/logrotate.conf /etc/logrotate.d; do
    [ -e "$d" ] && ls -l "$d" 2>/dev/null | head -10
  done
  echo
  echo "## 时区与 locale（影响时间戳归一化）"
  timedatectl 2>/dev/null | head -5 || date
  echo "LANG=${LANG:-unset} LC_ALL=${LC_ALL:-unset}"
} >> "$MANIFEST"

echo "[done] 样本已写入 $OUT/，清单：$MANIFEST"
echo "[note] 本脚本只读取源文件，未做任何写操作；可安全重复执行。"
