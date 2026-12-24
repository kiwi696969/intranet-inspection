<script setup lang="ts">
import { computed, ref, onMounted } from 'vue'
import { levels, localTime, ruleName, shortTitle, type Alert, type Journal, type Entry } from './data'
const props = defineProps<{
  initial: string
  items: Alert[]
  ledger: Journal
  run: string
  latest: boolean
  error: string
}>()
const emit = defineEmits<{ updated: [value: Journal]; detail: [a: Alert] }>()
const states = {
  open: '待处理',
  working: '处理中',
  pending: '待复核',
  resolved: '已复核关闭',
  false_positive: '已标误报',
}
type State = keyof typeof states
const actions: Record<State, State[]> = {
  open: ['working', 'false_positive'],
  working: ['pending', 'false_positive', 'open'],
  pending: ['resolved', 'working', 'false_positive'],
  resolved: ['open'],
  false_positive: ['open'],
}
const labels = {
  open: '重新打开',
  working: '开始处理',
  pending: '提交复核',
  resolved: '核对并关闭',
  false_positive: '标记误报',
}
const target = ref(''),
  filter = ref(''),
  note = ref(''),
  message = ref(''),
  saving = ref(false)
const dialog = ref<HTMLDialogElement>()
const rows = computed(() => {
  const all = new Map<string, Alert | Entry>()
  for (const item of [...props.items, ...props.ledger.entries]) {
    if (!all.has(item.fingerprint)) all.set(item.fingerprint, item)
  }
  const latest = new Map([...props.ledger.entries].reverse().map((e) => [e.fingerprint, e]))
  return Array.from(all.values(), (item) => {
    const current = latest.get(item.fingerprint)
    return { item, current, state: current?.state ?? 'open', present: 'severity' in item }
  })
})
const selected = computed(() => rows.value.find((r) => r.item.fingerprint === target.value))
const history = computed(() => props.ledger.entries.filter((e) => e.fingerprint === target.value))
function inspect(fp: string) {
  target.value = fp
  message.value = ''
  note.value = ''
  dialog.value?.showModal()
}
async function update(state: State) {
  if (!note.value.trim() || saving.value) return
  saving.value = true
  try {
    const response = await fetch('/api/reviews', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Inspect-Review': '1' },
      body: JSON.stringify({
        state,
        run_id: props.run,
        fingerprint: target.value,
        note: note.value.trim(),
        version: selected.value?.current?.version ?? 0,
      }),
    })
    const body = await response.json()
    if (!response.ok)
      throw new Error(typeof body.detail === 'string' ? body.detail : '提交失败，请检查备注。')
    emit('updated', body)
    note.value = ''
    message.value = '已保存至本机处置台账。'
  } catch (e) {
    message.value = String((e as Error).message)
  } finally {
    saving.value = false
  }
}
onMounted(() => {
  if (props.initial && !props.error) inspect(props.initial)
})
</script>
<template>
  <section class="list">
    <h2>告警处置 <small>当前台账 · 跨轮次</small></h2>
    <p class="note" v-if="!latest">正在回看历史，台账显示最新处置状态。请切回最新快照操作。</p>
    <p class="note" v-else-if="!ledger.enabled">
      本次为只读查看。启动 inspect web 时加 --review 可记录处置。
    </p>
    <p class="note" v-else>备注保存在本机独立台账。提交复核后，请在命令行完成新一轮全量巡检并刷新。</p>
    <p class="warn" v-if="error">{{ error }}</p>
    <template v-else>
      <div class="tabs">
        <button :class="{ on: !filter }" @click="filter = ''">全部 {{ rows.length }}</button>
        <button v-for="(name, key) in states" :class="{ on: filter === key }" @click="filter = key">
          {{ name }} {{ rows.filter((r) => r.state === key).length }}
        </button>
      </div>
      <div
        v-for="{ item, current, state, present } in rows.filter((r) => !filter || r.state === filter)"
        :key="item.fingerprint"
        class="caseRow"
      >
        <span class="tag" :class="'severity' in item ? item.severity : ''">{{
          'severity' in item ? levels[item.severity][0] : '历史'
        }}</span>
        <div>
          <strong>{{ shortTitle(item.title) }}</strong>
          <p>
            {{ ruleName(item.rule_id) }} · {{ item.fingerprint }}
            <span v-if="!present"> · 所选轮未见</span
            ><span v-if="state === 'resolved' && present && latest" class="danger">
              · 已再次命中，请重开</span
            >
          </p>
        </div>
        <span>{{ states[state] }}</span>
        <button class="link" @click="inspect(item.fingerprint)">
          {{ current ? '查看进度' : '处理' }} ↗
        </button>
      </div>
      <p v-if="!rows.some((r) => !filter || r.state === filter)" class="quiet">该状态下暂无记录</p>
    </template>
  </section>
  <dialog ref="dialog" aria-label="处置记录" @click.self="dialog?.close()">
    <div v-if="selected" class="sheet">
      <h2>处置记录 <button class="icon" aria-label="关闭记录" @click="dialog?.close()">✕</button></h2>
      <div class="instrument">{{ states[selected.state] }}　/　{{ target }}</div>
      <h3>{{ shortTitle(selected.item.title) }}</h3>
      <button class="link" v-if="'severity' in selected.item" @click="emit('detail', selected.item)">
        查看本轮证据 ↗
      </button>
      <p v-if="selected.state === 'pending'">
        核对最新全量快照。若原规则无有效结果、配置不一致或仍命中（含抑制），不能关闭。
      </p>
      <template v-if="ledger.enabled && latest">
        <textarea
          v-model="note"
          rows="3"
          maxlength="500"
          aria-label="处置备注"
          placeholder="填写处置依据或复核说明（必填，请勿输入凭据）"
        ></textarea>
        <div class="choices">
          <button
            v-for="state in actions[selected.state]"
            :disabled="saving || !note.trim()"
            class="primary"
            @click="update(state)"
          >
            {{ state === 'working' && selected.state === 'pending' ? '退回处理' : labels[state] }}
          </button>
        </div>
        <p role="status">{{ message }}</p>
      </template>
      <h4>变更历史</h4>
      <div v-for="e in history" class="event" :key="e.version">
        {{ states[e.state] }} · {{ localTime(e.recorded) }}
        <p>{{ e.note }}</p>
        <code>{{ e.run_id }}</code>
      </div>
      <p v-if="!history.length">尚无处置记录</p>
    </div>
  </dialog>
</template>
