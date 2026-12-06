<template>
  <!--
    ElConfigProvider 统一 Element Plus 的语言。
    不配的话，24 个页面的表格空状态全是英文「No Data」，
    分页器是「Go to / items per page」，日期选择器是英文月份 ——
    整个界面中文、组件英文，看起来很业余。
  -->
  <el-config-provider :locale="zhCn">
    <router-view />
  </el-config-provider>
</template>

<script setup>
import zhCn from 'element-plus/es/locale/lang/zh-cn'
</script>
