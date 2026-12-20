export type Run = { run_id: string; created_at: string; config_digest: string }
export type Level = 'high' | 'medium' | 'low' | 'info'
export type Alert = {
  severity: Level
  title: string
  rule_id: string
  subject: string
  host: string
  detail: string
  raw_text: string
  hash_diff: string
  config_ref: string
  locations: string[]
  compliance_text: string
  last_seen: string
  severity_reason_text: string
  suppressed_reason: string
  fingerprint: string
  raw_lines_label: string
}
export type Report = {
  score: Score
  meta: {
    host: string
    generated_at: string
    run_id: string
    total: number
    suppressed: number
    platform: string
    platform_note: string
    conclusion_complete: boolean
    tool_version: string
  }
  sections: { alerts: Alert[] }[]
  suppressed: Alert[]
  matrix: {
    covered: number
    total: number
    rows: {
      clause: string
      title: string
      hits: number
      verdict: string
      rules: string
      reason: string
      need: string
      summary: string
    }[]
  }
  coverage: {
    total: number
    read_count: number
    sources: {
      name: string
      status: string
      lines: number
      path: string
      reason: string
      status_note: string
    }[]
  }
  rules: {
    total: number
    rows: { rule_id: string; verdict: string; count: number; source: string; note: string }[]
  }
  undetermined: {
    total: number
    rows: { object: string; reason: string; hint: string; counted_label: string }[]
  }
  extra: { compliance_problems: string[]; snapshot_replay: string }
}
export const levels = {
  high: ['高危', '#ff606f'],
  medium: ['中危', '#ffbc53'],
  low: ['低危', '#59e3e5'],
  info: ['信息', '#c3adff'],
} as const
export const keys = Object.keys(levels) as Level[]
const names: Record<string, string> = {
  ssh_brute_force: 'SSH 暴力破解',
  ssh_root_login: 'SSH 特权登录',
  web_login_bruteforce: 'Web 登录爆破',
  web_scan_detect: 'Web 扫描探测',
  web_injection: 'Web 注入痕迹',
  sudo_failure: 'Sudo 认证失败',
  file_integrity: '文件完整性',
  uid_zero_account: '特权账号检查',
  cron_suspicious: '异常定时任务',
  sshd_weak_config: 'SSH 配置检查',
  suid_unexpected: 'SUID 文件检查',
  world_writable_sensitive: '敏感文件权限',
}
export const ruleName = (id: string) => names[id] ?? id
export const localTime = (s: string) => new Date(s).toLocaleString('sv-SE')
export async function read<T>(url: string): Promise<T> {
  const response = await fetch(url)
  if (!response.ok)
    throw new Error((await response.json().catch(() => ({}))).detail || '无法读取数据，请重试。')
  return response.json()
}

// 只压缩列表里的路径，原始证据仍在详情中。
export const shortTitle = (title: string) => title.replace(/([A-Z]:[\\/]).*?([\\/]etc[\\/])/i, '…$2')
export type Entry = {
  fingerprint: string
  title: string
  rule_id: string
  version: number
  recorded: string
  note: string
  run_id: string
  state: 'open' | 'working' | 'pending' | 'resolved' | 'false_positive'
}
export type Journal = { enabled: boolean; entries: Entry[] }
export type Score = {
  value: number | null
  provisional: boolean
  missing: string[]
  deduction: number
  lines: {
    level: Level | 'gap'
    weight: number
    count: number
    deduction: number
    fingerprints: string[]
  }[]
}
