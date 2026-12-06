<template>
  <!-- 布局全部由路由级组件承担：/v2/* 挂 LayoutV2，
       登录页自己不带布局（meta.noLayout）。
       V1 的内联布局（sidebar / 搜索 / 快速建项目 / 终端）已全部迁到
       LayoutV2.vue，这里不再需要任何分支判断。 -->
  <router-view />
</template>

<script setup>
// 无逻辑。布局、主题、快捷键都在 LayoutV2.vue。
</script>
