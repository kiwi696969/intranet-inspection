<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { read } from './data'
type Metrics = {
  TP: number
  FP: number
  TN: number
  FN: number
  accuracy: number | null
  precision: number | null
  recall: number | null
  fpr: number | null
  f1: number | null
}
type Sample = { label: string; expected: boolean; actual: boolean; result: string }
type Result = {
  version: string
  metrics: Metrics
  groups: { name: string; metrics: Metrics; cases: Sample[] }[]
}
const result = ref<Result>(),
  busy = ref(false),
  error = ref('')
const titles = { accuracy: '准确率', precision: '精确率', recall: '召回率', fpr: '误报率', f1: 'F1' }
const pct = (v: number | null) => (v === null ? '—' : (100 * v).toFixed(2) + '%')
async function run() {
  busy.value = true
  error.value = ''
  try {
    result.value = await read<Result>('/api/evaluation')
  } catch {
    error.value = '验证未完成，请检查本机临时目录权限并重试。'
    result.value = undefined
  } finally {
    busy.value = false
  }
}
onMounted(run)
</script>
<template>
  <section class="list">
    <h2>
      离线标注样本
      <button class="link" :disabled="busy" @click="run">{{ busy ? '计算中…' : '重新验证 ↻' }}</button>
    </h2>
    <p class="note">
      使用独立合成样本，日志标签按模拟工单是否需跟进确定，文件标签按内容是否改变确定。结果仅适用于这两组样本，与当前巡检轮次无关。
    </p>
    <p v-if="error" class="warn">{{ error }}</p>
    <template v-if="result">
      <div class="scoreGrid">
        <div v-for="(title, key) in titles">
          {{ title }}<b>{{ pct(result.metrics[key]) }}</b>
        </div>
      </div>
      <div class="block">
        <code>{{ result.version }}</code
        >　正确告警 TP {{ result.metrics.TP }}　误报 FP {{ result.metrics.FP }}　正确排除 TN
        {{ result.metrics.TN }}　漏报 FN {{ result.metrics.FN }}
      </div>
      <div class="scroll">
        <table>
          <thead>
            <tr>
              <th>样本组</th>
              <th>样本数</th>
              <th v-for="name in titles">{{ name }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="g in result.groups">
              <td>{{ g.name }}</td>
              <td>{{ g.cases.length }}</td>
              <td v-for="(_, k) in titles">{{ pct(g.metrics[k]) }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <h2>误报与漏报</h2>
      <template v-for="g in result.groups">
        <div class="block" v-for="c in g.cases.filter((x) => x.actual !== x.expected)">
          <span class="tag high">{{ c.actual ? '误报' : '漏报' }}</span
          >　{{ c.label }}　·　{{ g.name }}
        </div>
      </template>
      <details class="block" v-for="g in result.groups">
        <summary>{{ g.name }}　/　查看 {{ g.cases.length }} 条对照</summary>
        <div v-for="c in g.cases" class="sample">
          <span>{{ c.label }}</span> 预期 {{ c.expected ? '告警' : '正常' }}　实测
          {{ c.actual ? '告警' : '正常' }}　{{ c.result }}
        </div>
      </details>
    </template>
  </section>
</template>
