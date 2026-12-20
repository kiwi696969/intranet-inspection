<script setup lang="ts">
import { computed, onMounted, onBeforeUnmount, ref, watch } from 'vue'
import { init, use, type ECharts } from 'echarts/core'
import { PieChart, BarChart, LineChart } from 'echarts/charts'
import { SVGRenderer } from 'echarts/renderers'
import { GridComponent } from 'echarts/components'
import { keys, levels, ruleName, read, localTime, type Run, type Alert, type Level } from './data'

use([PieChart, BarChart, LineChart, SVGRenderer, GridComponent])
type Point = Run & { total: number | null; suppressed: number | null }
const trend = ref<Point[]>([]),
  history = ref(false),
  notice = ref('')
async function toggle() {
  history.value = !history.value
  if (history.value) {
    notice.value = '正在读取趋势…'
    try {
      trend.value = await read<Point[]>('/api/trend')
      notice.value = trend.value.length ? '' : '暂无快照'
    } catch {
      notice.value = '无法读取趋势，请重试'
    }
  }
  draw()
}
const props = defineProps<{ items: Alert[] }>()
const emit = defineEmits<{ level: [level: Level]; rule: [id: string] }>()
const donut = ref<HTMLElement>(),
  bars = ref<HTMLElement>()
const counts = computed(() => keys.map((k) => props.items.filter((a) => a.severity === k).length))
const ranking = computed(() => {
  const map = new Map<string, number>()
  for (const a of props.items) map.set(a.rule_id, (map.get(a.rule_id) ?? 0) + 1)
  return [...map].sort((a, b) => b[1] - a[1]).slice(0, 5)
})
let pie: ECharts, bar: ECharts
const observer = new ResizeObserver(() => {
  pie.resize()
  bar.resize()
})
function draw() {
  pie.setOption(
    {
      animation: false,
      series: [
        {
          type: 'pie',
          radius: ['70%', '91%'],
          label: { show: false },
          emphasis: { scaleSize: 3 },
          itemStyle: { borderWidth: 3, borderColor: '#fff', borderRadius: 5 },
          data: keys.map((k, i) => ({ value: counts.value[i], itemStyle: { color: levels[k][1] } })),
        },
      ],
    },
    true,
  )
  if (history.value) {
    bar.setOption(
      {
        animation: false,
        grid: { left: 30, right: 30, top: 25, bottom: 51 },
        xAxis: {
          type: 'category',
          data: trend.value.map((p) => localTime(p.created_at).slice(5).replace(' ', '\n')),
          axisLabel: { color: '#708099', hideOverlap: true, lineHeight: 16 },
          axisTick: { show: false },
        },
        yAxis: { type: 'value', minInterval: 1, splitNumber: 3, axisLabel: { color: '#708099' } },
        series: (['total', 'suppressed'] as const).map((key, i) => ({
          type: 'line',
          symbolSize: 8,
          color: i ? '#815be4' : '#3465ef',
          label: { show: true, position: i ? 'bottom' : 'top' },
          data: trend.value.map((p) => p[key]),
        })),
      },
      true,
    )
    return
  }
  bar.setOption(
    {
      animation: false,
      grid: { top: 0, bottom: 0, left: 115, right: 38 },
      xAxis: { type: 'value', show: false, min: 0, max: ranking.value[0]?.[1] || 1 },
      yAxis: {
        type: 'category',
        inverse: true,
        data: ranking.value.map(([id]) => ruleName(id)),
        axisLine: { show: false },
        axisTick: { show: false },
        axisLabel: { margin: 14, color: '#465470', fontSize: 13, width: 100, overflow: 'truncate' },
      },
      series: [
        {
          type: 'bar',
          barWidth: 11,
          showBackground: true,
          backgroundStyle: { color: '#eff3fa', borderRadius: 4 },
          label: {
            show: true,
            position: 'right',
            color: '#26334c',
            fontWeight: 600,
            fontSize: 13,
            distance: 10,
          },
          itemStyle: {
            borderRadius: 4,
            color: {
              type: 'linear',
              x: 0,
              x2: 1,
              y: 0,
              y2: 0,
              colorStops: [
                { offset: 0, color: '#3767ed' },
                { offset: 1, color: '#77a6ff' },
              ],
            },
          },
          data: ranking.value.map(([, count]) => count),
        },
      ],
    },
    true,
  )
}
onMounted(() => {
  pie = init(donut.value!, undefined, { renderer: 'svg' })
  bar = init(bars.value!, undefined, { renderer: 'svg' })
  pie.on('click', (p) => emit('level', keys[p.dataIndex]))
  bar.on('click', (p) => {
    if (!history.value) emit('rule', ranking.value[p.dataIndex][0])
  })
  observer.observe(donut.value!)
  observer.observe(bars.value!)
  draw()
})
watch(() => props.items, draw, { flush: 'post' })
onBeforeUnmount(() => {
  observer.disconnect()
  pie.dispose()
  bar.dispose()
})
</script>

<template>
  <div class="charts">
    <section>
      <h2>
        {{ history ? '近期告警趋势' : '规则命中排行' }}
        <button class="link" @click="toggle">{{ history ? '查看排行' : '查看趋势' }}</button>
      </h2>
      <div
        ref="bars"
        class="bars"
        role="img"
        :aria-label="
          history
            ? trend
                .map((p) => localTime(p.created_at) + ' 告警 ' + p.total + ' 抑制 ' + p.suppressed)
                .join('，')
            : ranking.map(([id, n]) => ruleName(id) + n + '条').join('，')
        "
      ></div>
      <p v-if="history" class="caption">
        <span>● 本轮告警</span>　<span>● 已抑制</span>　最近 {{ trend.length }} 轮{{
          trend.some((p) => p.total === null) ? ' · 缺失处无法回放' : ''
        }}
      </p>
      <p v-if="history ? notice : !items.length" class="none">
        {{ history ? notice : '本轮没有告警记录' }}
      </p>
    </section>
    <section>
      <h2>风险等级分布</h2>
      <div class="distribution">
        <div class="donut">
          <div ref="donut"></div>
          <div class="center">
            <b>{{ items.length }}</b
            >告警记录
          </div>
        </div>
        <div class="legend">
          <button v-for="(key, i) in keys" :key="key" @click="emit('level', key)">
            <i :style="{ background: levels[key][1] }"></i>{{ levels[key][0] }} <b>{{ counts[i] }}</b>
            <span>{{ items.length ? ((counts[i] * 100) / items.length).toFixed(1) : 0 }}%</span>
          </button>
        </div>
      </div>
    </section>
  </div>
</template>
