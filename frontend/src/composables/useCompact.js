// 断点判断：宽屏 / 笔记本 / 平板 / 手机
//
// 为什么不用纯 CSS：表格的列是组件属性（min-width / v-if），
// 光靠媒体查询改不了「这一列在手机上不显示」。所以给出一个响应式的 isCompact，
// 列显隐和列宽跟着它走。
//
// 断点（和设计语言一致）：
//   ≤ 768  手机 / 窄窗口：表格只留「是谁 + 什么状态 + 一个关键数字」
//   ≤ 1024 平板：外壳变抽屉
//   ≥ 1680 宽屏：栏宽放大
import { onMounted, onUnmounted, ref } from 'vue'

export function useCompact(maxWidth = 768) {
  // 首帧就要是对的：放到 onMounted 里会让手机上先按宽屏渲染一遍再缩，
  // 表格会闪一下横向溢出。
  // jsdom 没有 matchMedia：测试里退化成「宽屏」，不要因此抛错
  const hasMQ = typeof window !== 'undefined' && typeof window.matchMedia === 'function'
  const mq = hasMQ ? window.matchMedia(`(max-width: ${maxWidth}px)`) : null
  const mqNarrow = hasMQ ? window.matchMedia('(max-width: 1280px)') : null

  const isCompact = ref(mq ? mq.matches : false)
  const isNarrow = ref(mqNarrow ? mqNarrow.matches : false)

  const sync = () => {
    isCompact.value = mq ? mq.matches : false
    isNarrow.value = mqNarrow ? mqNarrow.matches : false
  }

  onMounted(() => {
    sync()
    mq?.addEventListener('change', sync)
    mqNarrow?.addEventListener('change', sync)
  })

  onUnmounted(() => {
    mq?.removeEventListener('change', sync)
    mqNarrow?.removeEventListener('change', sync)
  })

  return { isCompact, isNarrow }
}