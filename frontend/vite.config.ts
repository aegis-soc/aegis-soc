import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

// 构建戳：本文件运行在 Node 里，镜像构建时由 Dockerfile 把 AEGIS_UI_COMMIT /
// AEGIS_UI_BUILD_TIME 透传进来。前端镜像里没有 .git，不主动写进产物，
// 「浏览器里这份界面是哪一次构建」就只能靠猜——而这正是「build 了还是旧界面」
// 最难过的一关。
const uiCommit = (process.env.AEGIS_UI_COMMIT || 'dev').slice(0, 12)
const uiBuiltAt = process.env.AEGIS_UI_BUILD_TIME || new Date().toISOString()

export default defineConfig({
  define: {
    __AEGIS_UI_COMMIT__: JSON.stringify(uiCommit),
    __AEGIS_UI_BUILT_AT__: JSON.stringify(uiBuiltAt),
  },
  plugins: [
    vue(),
    {
      name: 'aegis-build-stamp',
      // 也写进 index.html：不登录、不开页面，curl 一下就知道服务端给的是哪一次构建
      transformIndexHtml(html: string) {
        return html.replace(
          '</head>',
          `  <meta name="aegis-ui-build" content="${uiCommit} ${uiBuiltAt}" />\n  </head>`,
        )
      },
    },
  ],
  server: {
    port: 5173,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
      },
    },
  },
  build: {
    outDir: 'dist',
    chunkSizeWarningLimit: 1500,
    rollupOptions: {
      output: {
        manualChunks: {
          vendor: ['vue', 'vue-router', 'axios'],
          element: ['element-plus', '@element-plus/icons-vue'],
        },
      },
    },
  },
})
