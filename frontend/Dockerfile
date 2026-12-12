FROM node:20-alpine AS build
WORKDIR /app

# 构建参数：默认留空 = 官方 registry。境内构建可在 .env 里设 AEGIS_NPM_REGISTRY，
# 或临时 --build-arg NPM_REGISTRY=https://registry.npmmirror.com
# （npm 10 会把 lockfile 里 registry.npmjs.org 的 resolved 地址替换为这里配置的源）
ARG NPM_REGISTRY=

# 按 lockfile 安装，保证镜像构建可复现
COPY package.json package-lock.json ./
RUN if [ -n "$NPM_REGISTRY" ]; then \
      echo "npm registry: $NPM_REGISTRY"; \
      npm ci --no-audit --no-fund --registry="$NPM_REGISTRY"; \
    else \
      echo "npm registry: 官方源"; \
      npm ci --no-audit --no-fund; \
    fi

COPY index.html vite.config.ts ./
COPY src ./src

# 界面构建戳：写进 bundle 与 index.html，回答「浏览器加载的到底是哪一次构建」。
# 前端镜像里没有 .git，只能由 compose / deploy.sh 注入；直跑 npm run build 时留空，
# 构建戳退回 dev + 本机时间。
#
# 这两个 ARG **故意声明在这里**（不在文件顶部）：ARG 只让「引用它的 RUN」缓存失效。
# 若声明在 npm ci 之前，每次升级都会重装一遍 node_modules（几分钟白等）。
ARG GIT_COMMIT=
ARG BUILD_TIME=
RUN echo "构建戳：commit=${GIT_COMMIT:-dev} time=${BUILD_TIME:-（本机构建时间）}" \
 && AEGIS_UI_COMMIT="$GIT_COMMIT" AEGIS_UI_BUILD_TIME="$BUILD_TIME" npm run build

FROM nginx:1.27-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
