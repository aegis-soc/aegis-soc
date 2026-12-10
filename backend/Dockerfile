FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TZ=Asia/Shanghai \
    PIP_NO_CACHE_DIR=1

# 构建参数：默认留空 = 走官方 PyPI。
# 境内构建慢或超时（pip 拉大索引页会被掐断）时，在 .env 里设 AEGIS_PIP_INDEX，
# 由 docker-compose.yml 透传进来；也可以临时用 --build-arg 覆盖：
#   docker compose build --build-arg PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple api
# 内网 HTTP 源需要额外给主机名（HTTPS 源不用填）：
#   AEGIS_PIP_TRUSTED_HOST=pypi.internal.example.com
ARG PIP_INDEX_URL=
ARG PIP_TRUSTED_HOST=

# 版本信息：提交号由 install.sh / CI 通过构建参数注入（镜像里没有 .git）。
# 构建时间不放进 ARG——那会让每次构建都变一个参数、缓存全失效；
# 改成写一个文件，容器里直接读，见 app/services/version_info.py。
ARG GIT_COMMIT=
ARG GIT_TAG=
ENV AEGIS_GIT_COMMIT=$GIT_COMMIT \
    AEGIS_GIT_TAG=$GIT_TAG

WORKDIR /app

COPY requirements.txt ./
RUN set -eu; \
    extra=""; \
    if [ -n "$PIP_INDEX_URL" ]; then extra="--index-url $PIP_INDEX_URL"; fi; \
    if [ -n "$PIP_TRUSTED_HOST" ]; then extra="$extra --trusted-host $PIP_TRUSTED_HOST"; fi; \
    echo "pip index: ${PIP_INDEX_URL:-官方 PyPI}"; \
    pip install --no-cache-dir $extra -r requirements.txt

COPY app ./app
COPY plugins ./plugins
COPY workers ./workers
# data/ 在 git 里只有 .gitkeep；若构建机已跑 scripts/fetch_geoip.py，则把
# ip2region_v4.xdb 一并带上（compose 已用 ./backend/data 挂载覆盖，此处兜底）。
# 缺失时 geoip 按可降级设计返回空归属地，不阻断启动。
COPY data ./data

# 构建时间落在镜像里，页面「运行状态」据此显示
RUN date -u +%Y-%m-%dT%H:%M:%SZ > /app/.build_time && cat /app/.build_time

# 主密钥目录：compose 用命名卷挂在这里（首挂会继承本节点的属主与权限）。
# 先建好再收紧权限，避免卷被初始化成 755 之后别人还能读。
RUN mkdir -p /app/secrets && chmod 700 /app/secrets

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2"]
