import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
import Components from 'unplugin-vue-components/vite'
import AutoImport from 'unplugin-auto-import/vite'
import { ElementPlusResolver } from 'unplugin-vue-components/resolvers'

export default defineConfig({
  plugins: [
    vue(),
    // Element Plus 按需引入。
    // 全量引入时 vendor-element 是 958 kB（gzip 308 kB），
    // 首屏要下载这么多，客户内网带宽差时打开要等好几秒。
    // 按需之后只打包实际用到的组件。
    AutoImport({
      resolvers: [ElementPlusResolver()],
      dts: false,
    }),
    Components({
      resolvers: [ElementPlusResolver()],
      dts: false,
    }),
  ],
  server: {
    port: 3000,
    proxy: {
      '/api': { target: 'http://localhost:8000', changeOrigin: true },
      '/ws': { target: 'ws://localhost:8000', ws: true, changeOrigin: true },
    },
  },
  build: {
    rollupOptions: {
      output: {
        manualChunks: {
          'vendor-vue': ['vue', 'vue-router', 'pinia'],
        },
      },
    },
    chunkSizeWarningLimit: 800,
  },
  test: {
    environment: 'jsdom',
    globals: true,
    // 不改这里的话，按需引入的 Element Plus 组件会 import 真实 .css 文件，
    // vitest 不认识 .css 扩展名，直接报 Unknown file extension ".css"。
    // 单元测试不验样式，跳过即可。
    css: false,
    server: {
      deps: {
        inline: ['element-plus'],
      },
    },
  },
})
