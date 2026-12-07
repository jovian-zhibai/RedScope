.PHONY: setup dev build up down bundle pull-engines pull-templates test test-smoke test-engines test-reports test-scan-status test-knowledge test-ops test-import-export test-write test-all migrate backup restore clean help preflight install test-concurrency test-all-plus

# ── 构建 ────────────────────────────────────────────────────────────────
# DOCKER_BUILDKIT=0 不是可选项，是这个环境下唯一能成功的构建方式。
# buildkit 拉基础镜像时会走 IPv6（2a03:2880:...:443），本机不通，报
#   failed to fetch anonymous token: dial tcp [2a03:2880:...]:443: i/o timeout
# 而 docker compose up 不检查构建结果，会照常用旧镜像启动 —— 表现为
# 「改了代码没效果」，极难排查。旧 builder 用本地缓存，稳定。
DOCKER_BUILDKIT ?= 0
export DOCKER_BUILDKIT

setup:
	@echo "=== 安装后端依赖 ==="
	cd backend && pip install -r requirements.txt
	@echo "=== 安装前端依赖 ==="
	cd frontend && npm install
	@echo "=== 完成 ==="

dev:
	@echo "启动后端..."
	cd backend && uvicorn backend.main:app --reload --host 0.0.0.0 --port 8000 &
	@echo "启动前端..."
	cd frontend && npm run dev

build:
	@echo "=== 构建镜像（DOCKER_BUILDKIT=$(DOCKER_BUILDKIT)）==="
	docker compose build

up:
	@echo "=== 构建并启动（DOCKER_BUILDKIT=$(DOCKER_BUILDKIT)）==="
	docker compose up -d --build
	@echo ""
	@echo "================================================"
	@echo "  RedScope 启动中，等待服务就绪..."
	@echo "================================================"
	@sleep 8
	@echo ""
	@if [ -f data/init-password ]; then \
		echo "================================================"; \
		cat data/init-password; \
		echo "================================================"; \
	fi
	@echo ""
	@echo "  访问地址: http://localhost:3000"
	@echo "  API 文档: http://localhost:8000/docs"
	@echo ""
	@echo "  查看日志: docker compose logs -f backend"
	@echo "  停止服务: make down"
	@echo "================================================"

down:
	docker compose down

# ── 测试 ────────────────────────────────────────────────────────────────
# 全部是打真实服务的端到端脚本，需要对 127.0.0.1:8000 和 127.0.0.1:9090 可达。
test: test-all

test-all:
	@bash scripts/test_all.sh

# 前端不需要起服务：构建 + 单元测试 + 接口覆盖都能离线跑
test-fe:
	@cd frontend && npm run build && npm test

api-coverage:
	@python3 scripts/check_api_coverage.py --strict

api-matrix:
	@python3 scripts/check_api_coverage.py --markdown docs/api-page-matrix.md

test-smoke:
	@python3 scripts/e2e_smoke.py

test-engines:
	@python3 scripts/test_engines.py $(ENGINES)

test-reports:
	@python3 scripts/test_reports.py

test-scan-status:
	@python3 scripts/verify_scan_status.py

test-knowledge:
	@python3 scripts/test_baseline_knowledge.py

test-ops:
	@python3 scripts/test_ops.py

test-import-export:
	@python3 scripts/test_import_export.py

test-write:
	@python3 scripts/test_write_ops.py

migrate:
	cd backend && alembic revision --autogenerate -m "$(msg)"
	cd backend && alembic upgrade head

backup:
	bash scripts/backup.sh

restore:
	bash scripts/restore.sh $(file)

clean:
	docker compose down -v
	rm -rf backend/__pycache__ backend/**/__pycache__
	rm -rf frontend/node_modules frontend/dist

help:
	@echo "构建:"
	@echo "  make build         构建镜像（自动 DOCKER_BUILDKIT=0）"
	@echo "  make up            构建并启动，打印初始密码"
	@echo "  make down          停止"
	@echo ""
	@echo "测试（都需要服务已启动）:"
	@echo "  make test          全部（需要服务已启动）"
	@echo "  make test-fe       前端构建 + 单元测试（不需要起服务）"
	@echo "  make api-coverage  接口 × 前端调用 覆盖检查（有缺口就失败）"
	@echo "  make test-smoke    冒烟 33 项（项目/漏洞/报告/移动端/越权/复测）"
	@echo "  make test-engines  扫描引擎端到端（可指定 ENGINES=\"nmap httpx\"）"
	@echo "  make test-reports  报告生成与四种格式导出"
	@echo "  make test-scan-status  任务状态诚实性（成功/失败/超时/僵尸）"
	@echo "  make test-knowledge    基线 + 知识库"
	@echo "  make test-ops          会话/凭据/截图/录制/风险接受/模板"
	@echo "  make test-import-export 插件包/项目归档/CSV/Nessus 导入导出"
	@echo "  make test-write        写操作（改/删/批量/越权/软删可见性）"

# ── 部署与压测 ──────────────────────────────────────────────
preflight:
	@bash scripts/preflight.sh

install:
	@bash scripts/install.sh

test-concurrency:
	@python3 scripts/test_concurrency.py 5

test-all-plus: test test-concurrency
	@echo "全量 + 压测完成"

# ── 引擎镜像 ────────────────────────────────────────────────
# 国内现场 registry 常被拦，默认走镜像源；有代理时设 RSPULL_PREFIX= 走官方源
RSPULL_PREFIX ?= docker.1ms.run/

pull-engines:
	@echo "镜像前缀: $(RSPULL_PREFIX)（改官方源：make pull-engines RSPULL_PREFIX=）"
	@for spec in \
		instrumentisto/nmap:latest \
		projectdiscovery/nuclei:v3.3.8 \
		projectdiscovery/httpx:v1.6.9 \
		projectdiscovery/subfinder:v2.6.7 \
		sec32/dirsearch:latest \
		osodevops/wafw00f:latest \
		secsi/whatweb:latest \
		ayasechan/fscan:latest ; do \
		img=$${spec%:*}; tag=$${spec##*:}; \
		echo "→ $$img:$$tag"; \
		docker pull $(RSPULL_PREFIX)$$img:$$tag >/dev/null 2>&1 \
			&& docker tag $(RSPULL_PREFIX)$$img:$$tag $$img:$$tag \
			&& echo "   ✓" \
			|| echo "   ✗ 失败（换代理或换镜像源）"; \
	done
	@echo ""
	@echo "验证：bash scripts/preflight.sh"

pull-templates:
	@echo "拉取 nuclei 模板（走代理时设 HTTPS_PROXY）"
	@docker run --rm -v redscope_nuclei_templates:/t --entrypoint sh projectdiscovery/nuclei:v3.3.8 \
		-c "nuclei -update-templates -duc 2>&1 | tail -3; ls /t | head -3"

# ── 离线包 ────────────────────────────────────────────────
# 客户现场常没外网。打一个带源码 + 引擎镜像的离线包，拷过去直接 load。
# 注意排除 macOS 的 AppleDouble 文件（._*）：它们会被插件加载器当成
# YAML 去解析，报 'utf-8' codec can't decode byte 0xa3。
bundle:
	@ARCH=$$(uname -m); \
	if [ "$$ARCH" != "x86_64" ]; then \
		echo "⚠️  当前架构是 $$ARCH，导出的镜像只能在同一架构上 load。"; \
		echo "    客户如果是 x86_64，请在 x86 机器上跑 make bundle，"; \
		echo "    或者只带源码过去用 make pull-engines 现场拉。"; \
		echo ""; \
	fi
	@rm -rf dist/bundle && mkdir -p dist/bundle/images
	@echo "打包源码（排除 ._* / .DS_Store / 敏感文件 / 开发过程文档）"
	@tar --exclude='.git' --exclude='node_modules' --exclude='frontend/dist' \
	     --exclude='__pycache__' --exclude='*.pyc' --exclude='.DS_Store' \
	     --exclude='._*' --exclude='data/output' --exclude='output' \
	     --exclude='dist' \
	     --exclude='./.env' --exclude='.env.bak*' \
	     --exclude='./data/init-password' --exclude='./selfcheck.json' \
	     --exclude='./data/postgres' --exclude='./data/redis' \
	     --exclude='*.log' --exclude='*.pid' \
	     --exclude='./docs/ui-screenshots' --exclude='./docs/ui-screenshots-v3' \
	     --exclude='./docs/ui-screenshots-final' \
	     --exclude='./docs/design-prompt*.md' --exclude='./docs/design-notes.md' \
	     --exclude='./docs/design-handoff.md' --exclude='./docs/design-acceptance.md' \
	     --exclude='./docs/design-language.md' \
	     --exclude='./docs/ui-map.md' --exclude='./docs/api-page-matrix.md' \
	     --exclude='./docs/design-coverage-*.md' \
	     --exclude='./.reasonix' \
	     -czf dist/bundle/redscope-src.tar.gz .
	@echo "导出引擎镜像（$$(uname -m) 架构 —— 只能在同一架构的机器上 load）"
	@for spec in projectdiscovery/nuclei:v3.3.8 instrumentisto/nmap:latest \
		projectdiscovery/httpx:v1.6.9 projectdiscovery/subfinder:v2.6.7 \
		sec32/dirsearch:latest osodevops/wafw00f:latest \
		secsi/whatweb:latest ayasechan/fscan:latest ; do \
		base=$$(echo $$spec | tr '/:' '__'); \
		echo "  → $$spec"; \
		docker save $$spec -o dist/bundle/images/$$base.tar || echo "    跳过"; \
	done
	@cp scripts/install.sh scripts/preflight.sh dist/bundle/ 2>/dev/null || true
	@echo "✓ 离线包: dist/bundle/"
	@du -sh dist/bundle 2>/dev/null
