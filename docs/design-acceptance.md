# 设计验收清单

设计稿落地到 `design/v3` 分支后，按这份清单逐项验。**不看好看不好看，看功能有没有丢。**

---

## 一、自动化检查（先跑，挡掉低级问题）

```bash
cd ~/code/RedScope

# 1. 构建能过
cd frontend && npm run build && cd ..

# 2. 部署自检 9 项
bash scripts/doctor.sh

# 3. 针对历史真 bug 的 10 条断言
bash scripts/selfcheck.sh

# 4. 接口未接入检查（设计不该减少调用点）
python3 - <<'EOF'
import json, re, urllib.request
from pathlib import Path
spec = json.load(urllib.request.urlopen("http://127.0.0.1:8000/openapi.json"))
backend = {(m.upper(), p.replace("/api/v1","")) for p, ms in spec["paths"].items()
           for m in ms if m in ("get","post","put","delete","patch")}
fe = Path("frontend/src")
paths = set()
for f in list(fe.rglob("*.vue")) + list(fe.rglob("*.js")):
    for m in re.finditer(r'[`\'"](/projects|/findings|/assets|/scans|/labs|/plugins|/auth|/knowledge|/tools|/testing|/baseline|/templates|/report-templates|/reports|/ai|/dashboard|/global|/ops|/sessions|/screenshots|/recordings)[^`\'"\s]*', f.read_text()):
        p = re.sub(r'\$\{[^}]*\}', '{}', m.group(1))
        p = re.sub(r'\{[^}]*\}', '{}', p)
        paths.add(p.rstrip('/'))
def norm(p):
    return re.sub(r'\{[^}]*\}', '{}', p).rstrip('/')
missing = [b for b in backend if norm(b[1]) not in paths]
print(f"后端 {len(backend)} 接口，前端未出现 {len(missing)} 个")
for m, p in sorted(missing):
    print(f"  {m:6} {p}")
EOF
```

**判定**：`doctor` 全绿、`selfcheck` 10/10、构建无错。接口未接入数**不能比改动前更多**（基线见下）。

**基线（改动前）**：后端 178 / 前端未出现 27（含 11 个真缺口，其中 4 个是误报/可选）

---

## 二、逐页功能验证（30 页）

每页至少做一件事，证明交互没坏。

| # | 页面 | 路由 | 必做的操作 | 通过标准 |
|---|---|---|---|---|
| 1 | 态势总览 | `/v2` | 看四个指标卡 + 三个状态灯 | 数字来自接口；状态灯绿/琥珀/红有文字说明，断后端时变红 |
| 2 | 项目管理 | `/v2/projects` | 新建项目（填必填项）→ 进入详情 | 实战模式缺客户名/授权期时**返回 400 并显示原因** |
| 3 | 项目详情 | `/v2/projects/:id` | 切 10 个 tab | 每个 tab 都能渲染，不白屏 |
| 4 | 资产 | `.../assets` | 添加资产 → 导入 CSV | 上传控件打开系统文件框（不是弹窗） |
| 5 | 扫描 | `.../scanning` | 新建扫描 → 看进度 | 进度轮询有变化；长任务有文字提示 |
| 6 | 漏洞 | `.../findings` | 多选 → 批量标记待复测 → 复测队列 | 队列弹窗列出刚标记的条目 |
| 7 | 作战记录 | `.../operations` | 切「凭据管理」→ 检查复用 | 弹窗显示复用主机数 + 建议 |
| 8 | 攻击链 | `.../attack-chain` | 看渲染 | 无数据时有引导文案 |
| 9 | 手工测试 | `.../testing` | 打开清单 | 清单项可勾选 |
| 10 | LLM 测试 | `.../llm-test` | 提交一次测试 | 有 loading，结果能显示 |
| 11 | 扫描任务（全局） | `/v2/scanning` | 看列表 | 空状态有引导，加载中有遮罩 |
| 12 | 漏洞（全局） | `/v2/vulns` | 筛选等级 | 筛选生效；失败时显示错误不是「没数据」 |
| 13 | 资产（全局） | `/v2/assets` | 搜索 | 搜索防抖生效 |
| 14 | AI 助手 | `/v2/ai` | 发一条消息 | 无 key 时降级返回规则结果，不报错 |
| 15 | 告警分析 | `/v2/alert-triage` | 粘贴一条告警分析 | 有结果 + ATT&CK 映射 |
| 16 | 移动应用 | `/v2/mobile-scan` | 上传/粘贴 | 有 120 秒超时的提示 |
| 17 | API 越权 | `/v2/api-diff` | 填两个账号对比 | 缺少第二账号时**明确说清**，不能静默失败 |
| 18 | 日志分析 | `/v2/log-analysis` | 粘贴日志 | 有检测结果 |
| 19 | AI 暴露面 | `/v2/ai-scan` | 输入目标扫描 | 结果按类型分组 |
| 20 | 供应链检测 | `/v2/cicd` | 粘贴 CI 配置 | 检出风险项 |
| 21 | 反弹 Shell | `/v2/shell` | 选类型 → 复制 | 复制成功有提示 |
| 22 | 漏洞情报 | `/v2/knowledge` | 搜索 + 手动添加 | 弹窗能提交 |
| 23 | 工具引擎 | `/v2/plugins` | 开关一个插件 | **切换后立即有「XX 已启用」提示**，刷新后状态保持 |
| 24 | 系统设置 | `/v2/settings` | 测试连通性 | 有结果反馈 |
| 25 | 靶场自检 | `/v2/labs` | 启动 → 自检 | **有 2-5 分钟的进度提示**；完成后 cleanup=done |
| 26 | 基线检查 | `/v2/baseline` | 打开检查弹窗 | 表单字段齐全 |
| 27 | 个人资料 | `/v2/profile` | 看基本信息 + 改密码 | 用户名/角色显示正常 |
| 28 | 报告模板 | `/v2/report-templates` | 新建模板 | 章节可勾选排序 |
| 29 | 登录 | `/v2/login` | 错误密码登录 | 有明确错误提示 |
| 30 | 404 | `/v2/不存在` | 访问 | 有返回首页的入口 |

**另外必测两条**：

- **token 过期**：把 localStorage 的 token 改坏 → 随便点一个请求 → **应自动跳登录页并清 token**，不能静默失败
- **后端挂掉**：`docker pause redscope-backend-1` → 刷新页面 → 加载中有遮罩、30 秒后显示中文错误 + 重试按钮 → `docker unpause`

---

## 三、回归（证明业务没被改坏）

```bash
PW=$(grep -oE '[A-Za-z0-9_-]{16,}' data/init-password | head -1)
docker cp scripts/regression.py redscope-backend-1:/tmp/reg.py
docker exec -e ADMIN_PWD="$PW" redscope-backend-1 python3 /tmp/reg.py
```

**通过标准**：5/5，报告 8 章齐全，含覆盖范围 / 复测记录 / 委托方。

---

## 四、视觉检查（这部分才看设计）

- [ ] 暗色：空状态不留大片死黑，有引导
- [ ] 暗色：区块标题能一眼看到
- [ ] 亮色：二级文字、表头、空状态文字对比度够
- [ ] 亮色：边框和分割线能看出结构
- [ ] 加载态：不只是转圈，有文字说明在等什么
- [ ] 错误态：和「真的没数据」明显区分
- [ ] 项目详情 10 个 tab：不再横排挤成一坨
- [ ] 三个待补功能有入口：TLS 国密 / 导入归档 / 越权规则

---

## 五、不通过就退回的情况

任何一条出现，直接打回：

1. ❌ 某个页面的接口调用变少或改错
2. ❌ 表单校验被删（比如实战模式不再校验授权期）
3. ❌ 空状态/加载态/错误态又混在一起
4. ❌ `doctor.sh` 或 `selfcheck.sh` 有红
5. ❌ 回归脚本跑不过
6. ❌ 我做的三个补丁被覆盖掉（凭据复用 / 复测队列 / 批量标记）

---

## 验收记录

| 日期 | 版本 | 结果 | 问题 |
|---|---|---|---|
| | | | |
