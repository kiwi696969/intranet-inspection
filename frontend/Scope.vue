<script setup lang="ts">
import { computed, ref } from 'vue'
import { shortTitle, keys, levels, ruleName, type Alert, type Level } from './data'
const props = defineProps<{ items: Alert[] }>()
const emit = defineEmits<{ show: [a: Alert]; level: [key: Level] }>()
const index = ref(0)
const selected = computed(() => props.items[index.value])
const points = computed(() =>
  props.items.slice(0, 48).map((item, i) => {
    const angle = ((i * 137.508 - 64) * Math.PI) / 180
    const radius = 39 + Math.sqrt(((i * 7) % 17) / 17) * 72
    return { item, x: 145 + radius * Math.cos(angle), y: 145 + radius * Math.sin(angle) }
  }),
)
</script>
<template>
  <section class="scope">
    <div class="plot">
      <div class="instrument">FIG. 01 &nbsp; / &nbsp; SIGNAL</div>
      <svg viewBox="0 0 290 290" class="radar" aria-label="告警分布，选择标记查看对应证据">
        <defs>
          <radialGradient id="phosphor">
            <stop stop-color="#2cff86" stop-opacity=".12" />
            <stop offset="1" stop-color="#1dff87" stop-opacity=".01" />
          </radialGradient>
        </defs>
        <circle cx="145" cy="145" r="124" fill="url(#phosphor)" />
        <g stroke="#28583e" stroke-width=".7" fill="none">
          <circle v-for="r in [31, 62, 93, 124, 127]" cx="145" cy="145" :r="r" :key="r" />
          <path
            v-for="n in 8"
            :key="'axis' + n"
            :transform="'rotate(' + n * 45 + ' 145 145)'"
            d="M145 18V141"
            stroke-dasharray="3 3"
          />
          <path
            v-for="n in 120"
            :key="'tick' + n"
            :transform="'rotate(' + n * 3 + ' 145 145)'"
            :d="n % 5 ? 'M145 15V12' : 'M145 15V7'"
            :stroke="n % 5 ? '#38644b' : '#8ce8ad'"
          />
        </g>
        <g class="sweep">
          <path
            v-for="n in 40"
            :key="n"
            :transform="'rotate(' + -n * 1.6 + ' 145 145)'"
            d="M145 145V21A124 124 0 0 1 148.6 21Z"
            fill="#43ff8c"
            :opacity="0.31 * (1 - n / 40)"
          />
          <path d="M145 145V21" stroke="#6bff99" stroke-width="1.3" />
        </g>
        <path d="M138 145h14m-7 -7v14" stroke="#92ffb2" stroke-width="1.2" />
        <g
          v-for="({ item, x, y }, i) in points"
          :key="i"
          :transform="'translate(' + x + ' ' + y + ')'"
          class="blip"
          tabindex="0"
          role="button"
          :aria-label="item.title"
          @focus="index = i"
          @mouseenter="index = i"
          @click="emit('show', item)"
          @keydown.enter.prevent="emit('show', item)"
          @keydown.space.prevent="emit('show', item)"
        >
          <circle r="10" fill="transparent" />
          <circle r="6.5" :fill="levels[item.severity][1]" opacity=".18" />
          <circle r="3.1" :fill="levels[item.severity][1]" />
          <path
            v-if="i === index"
            d="M-10 -4v-6h6m8 0h6v6m0 8v6h-6m-8 0h-6v-6"
            fill="none"
            stroke="#edfff4"
            stroke-width="1.1"
          />
        </g>
      </svg>
      <span class="plotLabel">快照投影 / {{ points.length }} 个标记</span>
    </div>
    <div class="focus">
      <div class="instrument">
        EVIDENCE &nbsp; / &nbsp; {{ selected ? String(index + 1).padStart(2, '0') : '—' }}
      </div>
      <template v-if="selected">
        <button class="target" @click="emit('show', selected)">
          <span class="tag" :class="selected.severity">{{ levels[selected.severity][0] }}</span>
          {{ ruleName(selected.rule_id) }} ↗
        </button>
        <div class="trace" :title="selected.title">
          {{ shortTitle(selected.title) }}
        </div>
        <div class="hash">FP &nbsp;{{ selected.fingerprint.slice(0, 16) }}</div>
      </template>
      <p v-else class="trace">本轮没有告警记录</p>
      <div class="legend">
        <button v-for="k in keys" :key="k" @click="emit('level', k)">
          <i :style="{ background: levels[k][1] }"></i>{{ levels[k][0]
          }}<b>{{ items.filter((a) => a.severity === k).length }}</b>
        </button>
      </div>
    </div>
  </section>
</template>
