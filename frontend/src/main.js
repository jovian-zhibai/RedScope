import { createApp } from 'vue'
import { createPinia } from 'pinia'
import 'element-plus/theme-chalk/dark/css-vars.css'

// 只注册实际用到的图标。
// 原来是 import * as ElementPlusIconsVue 全量注册（约 1000 个），
// 而全站只用到 20 个 —— 首屏因此多下载几百 KB。
// 新增图标时往这里加，别改回全量引入。
import {
  Bell, Connection, Cpu, DataBoard, Document, Download, FolderOpened, Grid,
  Iphone, MagicStick, Monitor, Plus, Promotion, Refresh, SetUp, Setting,
  Upload, VideoPlay, Warning, Search,
} from '@element-plus/icons-vue'

import App from './App.vue'
import router from './router'
import './assets/main.scss'
import './assets/steel-intel.scss'

const ICONS = {
  Bell, Connection, Cpu, DataBoard, Document, Download, FolderOpened, Grid,
  Iphone, MagicStick, Monitor, Plus, Promotion, Refresh, SetUp, Setting,
  Upload, VideoPlay, Warning, Search,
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
