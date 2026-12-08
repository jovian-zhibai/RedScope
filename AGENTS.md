# RedScope · 干活规则

> 这份文件给在这里干活的人（我 / Pi / 未来的你）看。
> 读它比读源码快，比问人快。**每次动这个项目之前，先读完这一页。**

## 这是什么

红队攻防平台。从资产测绘 → 漏洞利用 → 报告交付，覆盖一次完整攻防项目的全流程。

**当前版本**：v3.0.0（2026-12-07 发版，tag 已推，CI 全绿）

**对外口径（重要）**：这是**红队工具**，不是「安服交付工具」。蓝队能力属于红队自检，别在外面对客户说成「我们收缩成安服了」。

## 底线（违反任何一条，停下来问）

1. **绝不提交**：`.env` / `.env.bak*` / `data/init-password` / `selfcheck.json` / `.reasonix/`
   - 发版前必须跑一遍全历史扫描（见下面「发版巡检」）
2. **combat 模式必须填授权期**（客户名称 / 授权开始 / 授权截止），否则 400
   - 靶场 / 研究模式不强制
3. **前端端口只绑 `127.0.0.1`**，不许绑 `0.0.0.0`
4. **bundle 必须只手出客户能看的**：源码 + 引擎镜像 + 使用指南，不许带开发过程文档和截图
5. **不代发云元数据 / 回环地址请求**（SSRF 防护）
6. **破坏性检测默认关闭**，靶场实验不强制

## 验收标准（做完的判据）

**能机器判的一律用脚本，不靠人眼。**

| 什么时候 | 跑什么 | 合格线 |
|---|---|---|
| 改完后端代码 | `make test-all` | 全过 |
| 改完前端 | `cd frontend && npm run build` | 无 warning |
| 部署后自检 | `scripts/doctor.sh` | **9/9** |
| 部署后自检 | `scripts/selfcheck.sh` | **10/10** |
| 改了扫描逻辑 | `scripts/regression.py` | **5/5**（12 条漏洞 / 报告 8 章） |
| 改了报告模板 | `scripts/verify_templates.py` | **3/3** |
| 改了接口 | `make api-coverage` | 真缺口 **0** |
| 发版前 | CI（`.github/workflows/ci.yml`） | **两个 job 全绿** |

**以上任一项不达标 = 没做完，不许说「完成了」。**

## 发版巡检（每次发版前必做）

```bash
# 1. 全历史扫敏感信息（6 类）
git log --all -p | grep -oE "(sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|cli_[a-z0-9]{16,})" | sort -u

# 2. bundle 内容检查
tar -tzf dist/bundle/redscope-src.tar.gz | grep -cE "^\./\.env$|init-password|selfcheck\.json|reasonix"

# 3. CI 必须绿
gh run list --limit 1
```

**历史上踩过的坑**：`git add -A` 把 `.env.bak` 加进去过，被 GitHub Push Protection 拦下（报「Lark Application Secret」）。所以 `.gitignore` 里必须有 `.env.bak*`。

## 换会话怎么接

新会话第一件事读这三个：

1. `~/code/STATUS.md`（第〇节是交接状态）
2. `~/code/TASKS.md`（逐条任务流水）
3. 本文件

**要查历史细节**：`session_search(query='<关键词>', detail='full')`

## 关键路径

| 东西 | 位置 |
|---|---|
| 源码 | `~/code/RedScope` |
| 交付包 | `~/code/RedScope/dist/bundle/`（源码 707K + 8 个 arm64 引擎镜像） |
| 自动写日志的脚本 | `~/.hermes/scripts/doc_sync.py`（每天 21:00） |
| 前端 | `127.0.0.1:3000`（当前已随环境清空） |
| 后端 | `127.0.0.1:8000`（当前已随环境清空） |

## 已知的坑（踩过，别再踩）

- **`--force-recreate` ≠ 重建镜像**：改 Python 代码必须 `DOCKER_BUILDKIT=0 docker build` 再 `compose up`，否则容器还是旧的
- **`.gitignore` 对已跟踪文件无效**：必须 `git rm --cached` 才能真正移除
- **`docker image prune -af` 会删扫描引擎镜像**（它们没容器引用），删完扫描必失败
- **nuclei 模板卷是空的**：scan-runner 用 `-duc` 禁用检查，卷里没模板就报 `no templates provided for scan`；用前先 `docker run --rm -v redscope_nuclei_templates:/root/nuclei-templates projectdiscovery/nuclei:v3.3.8 -update-templates`
- **combat 模式缺授权期返回 400**，不是 bug，是设计

## 已知未完成

| 项 | 说明 |
|---|---|
| 真实客户误报率 | 只在 DVWA 和自己造的零漏洞站验证过，第一次真实项目时要校准 |
| `NetworkTopology` 打包 463KB | ECharts 全量引入，只用一个关系图 |
| 22 个页面的加载态 | v3 统一了核心页，工具页仍有空白 |
| AI 对话功能需配 Key | 报告总结 / 修复路线图走规则引擎，不需要；对话类要 LLM Key |
