<script setup lang="ts">
import { ref, computed, onMounted, onBeforeUnmount, watch, nextTick } from 'vue'
import {
  LayoutDashboard,
  BellRing,
  History,
  Database,
  ClipboardCheck,
  PanelLeft,
  Download,
  RefreshCw,
  ChevronRight,
  CircleHelp,
  Search,
  X,
  TriangleAlert,
  BellOff,
  CircleAlert,
  Server,
  LockKeyhole,
  CalendarDays,
  ArrowRight,
  FileSearch,
  ChevronDown,
  ListChecks,
  CircleCheck,
  ChevronLeft,
} from 'lucide-vue-next'
import Review from './Review.vue'
import Evaluation from './Evaluation.vue'
import { BookOpenCheck, Gauge, FlaskConical } from 'lucide-vue-next'
import type { Journal } from './data'
import Charts from './Charts.vue'
import {
  shortTitle,
  keys,
  levels,
  read,
  ruleName,
  localTime,
  type Report,
  type Alert,
  type Run,
} from './data'

const nav = [
  ['安全概览', LayoutDashboard],
  ['告警中心', BellRing],
  ['巡检历史', History],
  ['规则检查', ListChecks],
  ['数据源', Database],
  ['合规矩阵', ClipboardCheck],
  ['未判定项', CircleAlert],
  ['处置台账', BookOpenCheck],
  ['评分明细', Gauge],
  ['样本验证', FlaskConical],
] as const
const focusId = ref('')
const ledger = ref<Journal>({ enabled: false, entries: [] })
const ledgerError = ref('')
const page = ref(0),
  runs = ref<Run[]>([]),
  data = ref<Report>(),
  busy = ref(false),
  error = ref('')
const open = ref(false),
  help = ref<HTMLDialogElement>(),
  detail = ref<HTMLDialogElement>(),
  selected = ref<Alert>()
const level = ref(''),
  status = ref(''),
  rule = ref(''),
  search = ref(''),
  part = ref(1)
const active = computed(() => data.value?.sections.flatMap((s) => s.alerts) ?? [])
const items = computed(() => [...active.value, ...(data.value?.suppressed ?? [])])
const byKey = computed(() => new Map(items.value.map((a) => [a.severity + ':' + a.fingerprint, a])))
function contributions(level: string, ids: string[]) {
  return ids.map((id) => byKey.value.get(level + ':' + id)).filter((a): a is Alert => !!a)
}
const high = computed(() => items.value.filter((a) => a.severity === 'high').length)
const matched = computed(() =>
  items.value.filter(
    (a) =>
      (!level.value || level.value === a.severity) &&
      (!rule.value || rule.value === a.rule_id) &&
      (!status.value || (status.value === 'muted') === Boolean(a.suppressed_reason)) &&
      [a.title, a.host, a.subject, a.rule_id, ruleName(a.rule_id)]
        .join(' ')
        .toLowerCase()
        .includes(search.value.trim().toLowerCase()),
  ),
)
const visible = computed(() =>
  page.value === 0
    ? items.value.slice(0, 5)
    : matched.value.slice((part.value - 1) * 10, part.value * 10),
)
const url = (id: string) => '/api/report?run_id=' + encodeURIComponent(id)
watch([level, status, rule, search], () => (part.value = 1))
function go(n: number) {
  focusId.value = ''
  page.value = n
  open.value = false
  level.value = status.value = rule.value = search.value = ''
  part.value = 1
  window.scrollTo(0, 0)
}
function seeReview(fp: string) {
  detail.value?.close()
  go(7)
  focusId.value = fp
}
function filter(kind: string, value: string) {
  go(1)
  if (kind === 'level') level.value = value
  if (kind === 'rule') rule.value = value
  if (kind === 'status') status.value = value
}
async function load(id?: string) {
  if (busy.value) return
  busy.value = true
  error.value = ''
  try {
    if (!id) runs.value = await read<Run[]>('/api/runs')
    const key = id || runs.value[0]?.run_id
    data.value = key ? await read<Report>(url(key)) : undefined
    ledgerError.value = ''
    try {
      ledger.value = await read<Journal>('/api/reviews')
    } catch {
      ledgerError.value = '台账读取失败，请检查本地文件后刷新。'
      ledger.value = { enabled: false, entries: [] }
    }
    go(page.value === 2 && id ? 0 : page.value)
  } catch (e) {
    data.value = undefined
    error.value =
      e instanceof TypeError ? '连接失败，请确认 inspect web 正在运行。' : String((e as Error).message)
  } finally {
    busy.value = false
  }
}
async function show(a: Alert) {
  selected.value = a
  await nextTick()
  detail.value?.showModal()
}
const query = ref<HTMLInputElement>()
async function quickFind() {
  if (!data.value || detail.value?.open || help.value?.open) return
  go(1)
  await nextTick()
  query.value?.focus()
}
function shortcut(e: KeyboardEvent) {
  if (
    e.key === '/' &&
    !(e.target instanceof HTMLInputElement) &&
    !(e.target instanceof HTMLSelectElement) &&
    !e.ctrlKey &&
    !e.altKey &&
    !e.metaKey
  ) {
    e.preventDefault()
    quickFind()
  }
}
onMounted(() => {
  window.addEventListener('keydown', shortcut)
  load()
})
onBeforeUnmount(() => window.removeEventListener('keydown', shortcut))
</script>

<template>
  <div class="shell" :class="{ open }">
    <button v-if="open" class="veil" aria-label="关闭菜单" @click="open = false"></button>
    <aside>
      <div class="brand">
        <div class="mark">
          <svg viewBox="0 0 36 36" width="35" fill="none" stroke="currentColor" stroke-width="3">
            <path d="M3 12V4h10m10 0h10v8M3 24v8h10m10 0h10v-8M9 12l7 6-7 6m10 0h8" />
          </svg>
        </div>
        巡安 <span>INSPECT</span>
      </div>
      <nav>
        <template v-for="([title, icon], i) in nav" :key="title">
          <div v-if="i === 0 || i === 3 || i === 7" class="group">
            {{ i === 0 ? '工作台' : i === 7 ? '复核与验证' : '检查与合规' }}
          </div>
          <button
            :class="{ chosen: page === i }"
            @click="go(i)"
            :aria-current="page === i ? 'page' : undefined"
          >
            <component :is="icon" />{{ title }}
            <small v-if="i === 1 && items.length">{{ items.length }}</small>
            <small v-if="i === 6 && data?.undetermined.total">{{ data.undetermined.total }}</small>
          </button>
        </template>
      </nav>
      <div class="sideBottom">
        <LockKeyhole /> {{ ledger.enabled ? '本机处置模式' : '本机只读模式' }}
        <span v-if="data">v{{ data.meta.tool_version }}</span>
      </div>
    </aside>
    <main>
      <header>
        <button class="icon" @click="open = !open" aria-label="切换导航"><PanelLeft /></button>
        <span class="crumb">内网安全巡检与日志告警系统 <ChevronRight :size="15" /></span
        >{{ nav[page][0] }}
        <div class="right">
          <button class="quick" v-if="data" @click="quickFind">
            <Search :size="14" /> 检索告警 <kbd>/</kbd>
          </button>
          <span class="state" :class="{ bad: error }"
            ><i></i>{{ error ? '读取异常' : busy ? '正在读取' : '本地服务在线' }}</span
          >
          <button
            class="icon"
            title="刷新并查看最新快照"
            aria-label="刷新并查看最新快照"
            :disabled="busy"
            @click="load()"
          >
            <RefreshCw />
          </button>
          <button class="icon" title="使用说明" aria-label="使用说明" @click="help?.showModal()">
            <CircleHelp />
          </button>
        </div>
      </header>
      <article :aria-busy="busy">
        <div class="toolbar">
          <div>
            <h1><em>&gt;_</em> {{ nav[page][0] }}</h1>
            <div class="sub" v-if="data && page !== 9">
              <Server :size="15" />{{ data.meta.host }} <span>·</span> 快照回放 <span>·</span>
              {{ data.meta.platform }}
            </div>
          </div>
          <a v-if="page === 9" href="/api/evaluation" class="primary" download="evaluation.json"
            ><Download :size="17" />导出验证结果</a
          >
          <div class="actions" v-else-if="runs.length">
            <label class="picker"
              ><CalendarDays :size="16" />
              <select
                aria-label="选择快照"
                :value="data?.meta.run_id || ''"
                :disabled="busy"
                @change="load(($event.target as HTMLSelectElement).value)"
              >
                <option v-if="!data" value="" disabled>选择快照</option>
                <option v-for="(r, i) in runs" :value="r.run_id" :key="r.run_id">
                  {{ localTime(r.created_at) }} {{ i === 0 ? '（最新）' : ' · ' + r.run_id.slice(-4) }}
                </option></select
              ><ChevronDown :size="15" />
            </label>
            <a
              v-if="data"
              class="primary"
              :href="url(data.meta.run_id) + '&output=json'"
              :download="'inspection-' + data.meta.run_id + '.json'"
              ><Download :size="17" />导出 JSON</a
            >
          </div>
        </div>
        <Evaluation v-if="page === 9" />
        <section v-else-if="!data" class="empty">
          <FileSearch :size="40" />
          <h2>{{ error || (busy ? '正在读取巡检快照' : '暂无巡检快照') }}</h2>
          <p v-if="!busy && !error">请使用同一配置完成一次 inspect run，再刷新列表。</p>
          <button v-if="!busy" class="primary" @click="load()">重新读取</button>
        </section>
        <template v-else>
          <p v-if="data.extra.compliance_problems.length" class="warn">
            {{ data.extra.compliance_problems.join('；') }}
          </p>
          <template v-if="page === 0">
            <div class="runline">
              <code>RUN / {{ data.meta.run_id }}</code
              ><span>{{ data.meta.conclusion_complete ? '结论完整' : '结论不完整 · 需复核' }}</span
              ><b></b><code>{{ ledger.enabled ? 'REVIEW' : 'READ ONLY' }}</code>
            </div>
            <button class="scorebar" @click="go(8)">
              <code>RISK / 01</code><span>巡检评分</span
              ><strong>{{ data.score.value ?? '—' }} <small>/ 100</small></strong>
              <span class="meter"><i :style="{ width: (data.score.value ?? 0) + '%' }"></i></span>
              <span>{{ data.score.provisional ? '暂评 · 结论不完整' : '查看扣分依据' }} ↗</span>
            </button>
            <div class="metrics">
              <button @click="go(1)">
                <span class="tile"><BellRing /></span>告警记录 <b>{{ items.length }}</b><small
                  >本轮告警 {{ data.meta.total }} 条</small
                >
              </button>
              <button @click="filter('level', 'high')">
                <span class="tile red"><TriangleAlert /></span>高危记录 <b>{{ high }}</b><small
                  >含已抑制的高危告警</small
                >
              </button>
              <button @click="filter('status', 'muted')">
                <span class="tile purple"><BellOff /></span>冷静期抑制
                <b>{{ data.meta.suppressed }}</b><small>已计入告警记录</small>
              </button>
              <button @click="go(6)">
                <span class="tile orange"><CircleAlert /></span>未判定项
                <b>{{ data.undetermined.total }}</b><small>{{
                  data.meta.conclusion_complete ? '本轮结论完整' : '需人工确认'
                }}</small>
              </button>
            </div>
            <Charts
              @show="show"
              :key="data.meta.run_id"
              :items="items"
              @level="filter('level', $event)"
              @rule="filter('rule', $event)"
            />
          </template>

          <section v-if="page <= 1" class="list">
            <h2>
              {{ page ? '全部告警记录' : '本轮告警明细' }}
              <button v-if="!page" class="link" @click="go(1)">
                查看全部 <ArrowRight :size="16" />
              </button>
              <small v-else>共 {{ matched.length }} 条</small>
            </h2>
            <div v-if="page" class="filters">
              <label
                ><Search :size="16" /><input
                  type="search"
                  ref="query"
                  placeholder="搜索告警、规则或主机"
                  v-model="search"
              /></label>
              <select aria-label="风险等级" v-model="level">
                <option value="">全部等级</option>
                <option v-for="k in keys" :value="k">{{ levels[k][0] }}</option>
              </select>
              <select aria-label="告警状态" v-model="status">
                <option value="">全部状态</option>
                <option value="new">本轮告警</option>
                <option value="muted">已抑制</option>
              </select>
              <select aria-label="检查规则" v-model="rule">
                <option value="">全部规则</option>
                <option v-for="k in new Set(items.map((a) => a.rule_id))" :value="k">
                  {{ ruleName(k) }}
                </option>
              </select>
              <button class="link" @click="go(1)">重置</button>
            </div>
            <div class="scroll">
              <table class="alerts">
                <thead>
                  <tr>
                    <th>风险等级</th>
                    <th>告警名称</th>
                    <th>检查规则</th>
                    <th>告警状态</th>
                    <th>记录时间</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="a in visible" :key="a.fingerprint" @click="show(a)">
                    <td>
                      <span class="tag" :class="a.severity"><i></i>{{ levels[a.severity][0] }}</span>
                    </td>
                    <td :title="a.title">{{ shortTitle(a.title) }}</td>
                    <td>{{ ruleName(a.rule_id) }}</td>
                    <td>
                      <span class="muted" v-if="a.suppressed_reason"><BellOff :size="14" />已抑制</span
                      ><span v-else>本轮告警</span>
                    </td>
                    <td>{{ a.last_seen }}</td>
                    <td>
                      <button class="link" @click.stop="show(a)">
                        详情 <ChevronRight :size="14" />
                      </button>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
            <p v-if="!visible.length" class="quiet">
              {{ items.length ? '没有匹配的记录' : '本轮没有告警记录'
              }}{{ data.undetermined.total ? '，仍有 ' + data.undetermined.total + ' 项未判定' : '' }}
            </p>
            <div v-if="page && matched.length > 10" class="paging">
              <button aria-label="上一页" :disabled="part === 1" @click="part--"><ChevronLeft /></button>
              {{ part }} / {{ Math.ceil(matched.length / 10) }}
              <button aria-label="下一页" :disabled="part * 10 >= matched.length" @click="part++">
                <ChevronRight />
              </button>
            </div>
          </section>
          <section v-if="page === 2" class="list">
            <h2>最近 {{ runs.length }} 轮快照 <small>最多显示 100 轮</small></h2>
            <div class="scroll">
              <table>
                <thead>
                  <tr>
                    <th>保存时间</th>
                    <th>巡检轮次</th>
                    <th>配置摘要</th>
                    <th>操作</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="r in runs">
                    <td>{{ localTime(r.created_at) }}</td>
                    <td>{{ r.run_id }} {{ r.run_id === data.meta.run_id ? '（当前）' : '' }}</td>
                    <td>{{ r.config_digest }}</td>
                    <td>
                      <button class="link" @click="load(r.run_id)">
                        查看快照 <ChevronRight :size="15" />
                      </button>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </section>
          <section v-if="page === 3" class="list">
            <h2>
              检查规则 <small>{{ data.rules.total }} 条</small>
            </h2>
            <div class="scroll">
              <table>
                <thead>
                  <tr>
                    <th>名称</th>
                    <th>规则 ID</th>
                    <th>结果</th>
                    <th>记录数</th>
                    <th>说明</th>
                  </tr>
                </thead>
                <tbody>
                  <tr v-for="r in data.rules.rows">
                    <td>{{ ruleName(r.rule_id) }}</td>
                    <td>{{ r.rule_id }}</td>
                    <td>{{ r.verdict }}</td>
                    <td>{{ r.count }}</td>
                    <td>{{ r.note }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </section>
          <section v-if="page === 4" class="list">
            <h2>
              日志来源 <small>已读取 {{ data.coverage.read_count }} / {{ data.coverage.total }}</small>
            </h2>
            <div v-for="s in data.coverage.sources" class="block">
              <strong>{{ s.name }}</strong> · {{ s.lines }} 行
              <p>{{ s.path }}</p>
              {{ s.status_note }} {{ s.reason }}
            </div>
            <p v-if="!data.coverage.total" class="quiet">本轮未记录日志来源</p>
          </section>
          <section v-if="page === 5" class="list">
            <h2>
              等保条款 <small>覆盖 {{ data.matrix.covered }} / {{ data.matrix.total }}</small>
            </h2>
            <p class="note">覆盖表示有对应检查规则。条款是否符合请查看判定结果，并结合未判定项复核。</p>
            <details v-for="r in data.matrix.rows" class="block">
              <summary>
                {{ r.clause }}　{{ r.title }}
                <span :class="{ danger: r.verdict === '不符合' }"
                  >{{ r.verdict }} · 命中 {{ r.hits }}</span
                >
              </summary>
              <p>{{ r.summary }}</p>
              关联规则　{{ r.rules }}
              <p>{{ r.reason }} {{ r.need }}</p>
            </details>
          </section>
          <section v-if="page === 6" class="list">
            <h2>
              需人工确认 <small>{{ data.undetermined.total }} 项</small>
            </h2>
            <p class="note">{{ data.meta.platform_note }}</p>
            <div v-for="u in data.undetermined.rows" class="block">
              <strong>{{ u.object }}</strong> · {{ u.counted_label }}
              <p>{{ u.reason }}</p>
              {{ u.hint }}
            </div>
            <p class="quiet" v-if="!data.undetermined.total"><CircleCheck /> 本轮没有未判定项</p>
          </section>
          <Review
            :initial="focusId"
            v-if="page === 7"
            :key="data.meta.run_id"
            :items="items"
            :ledger="ledger"
            :error="ledgerError"
            :run="data.meta.run_id"
            :latest="runs[0]?.run_id === data.meta.run_id"
            @updated="ledger = $event"
            @detail="show"
          />
          <section class="list" v-if="page === 8">
            <h2>
              巡检评分 <small>按指纹去重 · {{ data.score.provisional ? '暂评' : '本轮评分' }}</small>
            </h2>
            <div class="scorebar">
              <strong>{{ data.score.value ?? '—' }} / 100</strong
              ><span class="meter"><i :style="{ width: (data.score.value ?? 0) + '%' }"></i></span
              ><span>原始扣分 {{ data.score.deduction }}</span>
            </div>
            <p class="note">
              从 100 分起扣，最低 0
              分。已抑制记录也计入，同一指纹取最高扣分。未判定项单独扣分。人工处置不改变快照分数，分值仅供排查排序。
            </p>
            <p class="note" v-if="data.score.missing.length">
              未完整执行或未判定：{{ data.score.missing.map(ruleName).join('、') }}
            </p>
            <p class="note" v-if="data.score.value === null">没有可确认执行的规则，本轮不出分。</p>
            <details class="block" v-for="line in data.score.lines" :open="line.level === 'high'">
              <summary>
                {{ line.level === 'gap' ? '未判定' : levels[line.level][0] }}　{{ line.count }} ×
                {{ line.weight }}<span>−{{ line.deduction }} 分</span>
              </summary>
              <button class="sample" v-if="line.level === 'gap'" @click="go(6)">查看未判定依据 ↗</button>
              <template v-else
                ><button
                  class="sample"
                  v-for="a in contributions(line.level, line.fingerprints)"
                  @click="show(a)"
                >
                  <span>{{ shortTitle(a.title) }}</span><code>{{ a.fingerprint }} ↗</code>
                </button></template
              >
            </details>
          </section>
          <footer>{{ data.extra.snapshot_replay }}　·　{{ data.meta.run_id }}</footer>
        </template>
      </article>
    </main>
  </div>
  <dialog ref="detail" @click.self="detail?.close()" aria-label="告警详情">
    <div v-if="selected" class="sheet">
      <h2>
        告警详情 <button class="icon" aria-label="关闭详情" @click="detail?.close()"><X /></button>
      </h2>
      <span class="tag" :class="selected.severity">{{ levels[selected.severity][0] }}</span>
      {{ selected.suppressed_reason ? '冷静期已抑制' : '本轮告警' }} · {{ selected.last_seen }}
      <h3>{{ selected.title }}</h3>
      <p>{{ selected.detail }}</p>
      <button class="link" v-if="page !== 7" @click="seeReview(selected.fingerprint)">
        查看处置记录 ↗
      </button>
      <h4>检查规则</h4>
      {{ selected.rule_id }} · {{ selected.host || data?.meta.host }}
      <h4>判定依据</h4>
      {{ selected.severity_reason_text || selected.subject }}
      <h4>关联条款</h4>
      {{ selected.compliance_text }}
      <h4>证据位置</h4>
      <p v-for="loc in selected.locations">{{ loc }}</p>
      <pre v-if="selected.hash_diff || selected.config_ref">{{
        [selected.hash_diff, selected.config_ref].filter(Boolean).join('\n')
      }}</pre>
      <template v-if="selected.raw_text"
        ><h4>原始记录 {{ selected.raw_lines_label }}</h4>
        <pre>{{ selected.raw_text }}</pre>
      </template>
      <h4>指纹</h4>
      {{ selected.fingerprint }}
    </div>
  </dialog>
  <dialog ref="help" aria-label="使用说明" @click.self="help?.close()">
    <div class="sheet">
      <h2>
        使用说明 <button class="icon" aria-label="关闭说明" @click="help?.close()"><X /></button>
      </h2>
      <h3>本机快照与处置</h3>
      <p>
        台账按指纹跨轮次保存。只有启用 --review
        后才能登记，原始证据始终只读。选择保存时间切换轮次。刷新会回到最新一轮，不会执行巡检、投递告警或重新判定冷静期。
      </p>
      <h3>如何读数</h3>
      <p>
        告警记录包含本轮告警和已抑制告警。抑制表示同一问题近期已被记录，不代表已修复。未判定项请单独复核。
      </p>
      <h3>使用报告</h3>
      <p>主机标签和合规映射取自当前配置。导出的 JSON 包含原始证据，请在内网妥善保管。</p>
    </div>
  </dialog>
</template>
