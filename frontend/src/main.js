import { createApp } from 'vue'
import { createPinia } from 'pinia'
import 'element-plus/theme-chalk/dark/css-vars.css'

// 只注册实际用到的图标。
// 原来是 import * as ElementPlusIconsVue 全量注册（约 1000 个），
// 而全站只用到 20 个 —— 首屏因此多下载几百 KB。
// 新增图标时往这里加，别改回全量引入。
import {
  Aim, Bell, Connection, Cpu, DataBoard, Document, Download, Files, FolderOpened,
  Grid, Iphone, MagicStick, Monitor, Notebook, Plus, Promotion, Reading, Refresh,
  SetUp, Setting, Share, Upload, VideoPlay, Warning, Search,
} from '@element-plus/icons-vue'

import App from './App.vue'
import router from './router'
// 样式分两层，顺序不能换：
//   1. main.scss      → 只剩 @use ./ds/index，里面是 tokens + reset + 8 个组件
//   2. steel-intel    → 外壳布局（侧栏/顶栏/主区/终端/登录），只引用 token
// 组件样式必须先于布局落地，否则布局里的 var() 在同层会拿到未定义值。
import './assets/main.scss'
import './assets/steel-intel.scss'

const ICONS = {
  Aim, Bell, Connection, Cpu, DataBoard, Document, Download, Files, FolderOpened,
  Grid, Iphone, MagicStick, Monitor, Notebook, Plus, Promotion, Reading, Refresh,
  SetUp, Setting, Share, Upload, VideoPlay, Warning, Search,
}

const app = createApp(App)
const pinia = createPinia()

for (const [key, component] of Object.entries(ICONS)) {
  app.component(key, component)
}

app.use(pinia)
app.use(router)
app.mount('#app')

document.documentElement.classList.add('dark')
