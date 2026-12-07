# RedScope 视觉重做 — 设计笔记

> 记录**为什么这么改**、**改前改后的定量差异**、以及**怎么验**。
> 第 1 批（设计系统）写第 1 章 + 基线；后续每批在自己那节补「改了什么、为什么」。

分支：`design/v3`　｜　不动：`main`

---

## 0. 改造前基线（2026-12-07，commit `e21a1a3` + 未提交前的 working tree）

第 8 批要用这组数证明「只有本轮改的东西变了」。

### 0.1 三项自动化

| 检查 | 命令 | 结果 |
|---|---|---|
| 构建 | `cd frontend && npm run build` | ✅ 通过，2.62s，无 warning |
| 结构自检 | `bash scripts/selfcheck.sh` | ✅ **10/10** |
| 部署体检 | `bash scripts/doctor.sh` | ✅ **全绿 9/9**（7 容器 / API / docker.sock / 39 表 23 索引 / 16 插件 / 6 引擎镜像 / 9674 字典 / 171Gi / 端口只绑本机） |

### 0.2 四个代码计数

| 指标 | 基线值 | 采集命令 |
|---|---|---|
| `v-loading` 出现次数 | **6** | `grep -ro "v-loading" --include=*.vue frontend/src \| wc -l` |
| `var(--rs-)` 引用（.vue 内） | **255** | `grep -ro "var(--rs-[a-z0-9-]*" --include=*.vue frontend/src \| wc -l` |
| `var(--rs2-)` 引用（.vue 内） | **80** | `grep -ro "var(--rs2-[a-z0-9-]*" --include=*.vue frontend/src \| wc -l` |
| 同上（含 .scss，全量） | `--rs-` **385** / `--rs2-` **287** | 去掉 `--include=*.vue` |
| 接口未接入 | 后端 **178** / 前端未出现 **20** | 见 0.3 |

两个补充事实：
- 6 处 `v-loading` 里有 1 处在 `views/TestingGlobal.vue`（死代码，第 8 批删），**活页面实际只有 5 处**。
- `--rs-` 在 .vue 里比 `--rs2-` 多 3 倍以上（255 : 80），所以**规范命名空间定为 `--rs-*`**，`--rs2-*` 降级为别名。原方案搞反了。

### 0.3 接口未接入：脚本有缺陷，基线重算

`docs/design-acceptance.md` 里的检查脚本有 3 个缺陷，导致数字不可信：

1. `m.group(1)` 取的是**前缀捕获组**，`/projects/${id}/findings` 只能提取到 `/projects`；
2. 正则以 `["'`]` 开头，改 `group(0)` 时会把引号一起吞进路径；
3. `[^"'`\s]*` 排除空白，`${row.id || row.name}` 这类模板字面量被空格截断；
4. 前缀白名单缺 `/health /search /pipelines /playbooks /metrics /api /notify`，这些一律漏判。

修正后的可复现脚本（结果：**178 / 20**）：

```python
import json, re, urllib.request
from pathlib import Path
spec = json.load(urllib.request.urlopen("http://127.0.0.1:8000/openapi.json", timeout=10))
backend = {(m.upper(), p.replace("/api/v1", "")) for p, ms in spec["paths"].items()
           for m in ms if m in ("get", "post", "put", "delete", "patch")}
PREFIX = ('/projects|/findings|/assets|/scans|/labs|/plugins|/auth|/knowledge|/tools|'
          '/testing|/baseline|/templates|/report-templates|/reports|/ai|/dashboard|'
          '/global|/ops|/sessions|/screenshots|/recordings|/health|/search|/pipelines|'
          '/playbooks|/metrics|/notify|/api')
pat = re.compile(r'''["'`]((?:%s)[^"'`]*)''' % PREFIX)

def norm(p):
    p = p.replace(' ', '')
    p = re.sub(r'\$\{[^}]*\}', '{x}', p)
    p = re.sub(r'\{[^}]*\}', '{x}', p)
    return p.rstrip('/')

paths = set()
for f in list(Path("frontend/src").rglob("*.vue")) + list(Path("frontend/src").rglob("*.js")):
    for m in pat.finditer(f.read_text()):
        paths.add(norm(m.group(1)))
missing = sorted(b for b in backend if norm(b[1]) not in paths)
print(f"后端 {len(backend)} 接口 / 前端未出现 {len(missing)} 个")
```

这 20 条里，**真缺口只有 4 个端点 / 3 个功能**（第 4 批补）：

| 功能 | 端点 | 前端命中数 |
|---|---|---|
| TLS / 国密探针 | `GET /tools/tls-probe/oids`、`POST /tools/tls-probe` | 0（确认为真缺口） |
| 导入项目归档 | `POST /projects/{id}/import/archive` | 0（确认为真缺口，`export/archive` 有、`import/archive` 无） |
| API 越权规则清单 | `GET /tools/api-diff/rules` | 0（确认为真缺口） |

其余 16 条是脚本误判或后端别名，已核实：
- `import/csv-assets`、`import/nessus` 走 `<el-upload :action="/api/v1/...">`，不是 `api.*` 调用；
- `/api/health`、`/api/search` 是 `/health`、`/search` 的后端别名；
- `/health`、`/search`、`/metrics`、`/pipelines`、`/playbooks`、`/plugins/categories`、`/knowledge/{id}`、`/auth/register`、`/screenshot view`、`export/findings-csv`、`proxy-route`、`link-assets`、`ingest/sources`、`ops/proxy/{id}` 属可选或未接入但非本次范围。

**验收口径**：第 8 批用上面的修正脚本复测，`20` 不能变大（补 3 个功能后应降到 **16**）。

---

## 1. 设计方向

**Steel Ops Console** —— 保留暗色工业底，但从「黑底上一个红点」升级成四级明度台阶（地面 / 面板 / 卡片 / 浮层）：结构靠**边框和明度差**承担，阴影只留给浮层；等宽字体只出现在**数据与标签**（IP、CVE、端口、指标数字、区块标签），正文用系统无衬线；语义固定为 **红=真危险、蓝=交互、琥珀=进行中、绿=通过**。亮色版走「冷灰纸面 + 钢蓝强调」，独立取值独立验收，不是把暗色洗白。

---

## 2. 色彩与对比度

### 2.1 验收方法（先定规则，再填数）

> **一个 token 的对比度 = 它在【所有可能渲染到的背景】上的最差值。**
> 正文/表格文字 ≥ **4.5:1**；大字（≥18px）与图标/必要图形 ≥ **3:1**；边框是结构不是文字，目标 **≥1.5:1**。
> 记录时必须写明「对哪两个颜色算的」，不接受只报一个数。

暗色越往上越亮（`elevated` 最亮），所以暗色的最差背景是 `elevated`；
亮色 `page` 最暗，所以亮色的最差背景是 `page`（斑马行 `#f6f8fc` 单独算一列）。

### 2.2 暗色（`html.dark` / `:root`）

| token | 值 | vs void `#070b12` | vs panel `#0c131f` | vs card `#111a2a` | vs elevated `#162234` | **最差** |
|---|---|---|---|---|---|---|
| `--rs-text-primary` | `#e8eef8` | 16.91 | 15.96 | 14.95 | 13.73 | **13.73** ✅ |
| `--rs-text-secondary` | `#9db0c9` | 8.90 | 8.41 | 7.87 | 7.23 | **7.23** ✅ |
| `--rs-text-tertiary` | `#7c8fa9` | 5.97 | 5.63 | 5.28 | 4.84 | **4.84** ✅（紧） |
| `--rs-text-placeholder` | `#5d6f88` | 3.84 | 3.63 | 3.40 | 3.12 | **3.12**（仅占位，豁免） |
| `--rs-accent` | `#5aa9ff` | 8.03 | 7.58 | 7.10 | 6.52 | **6.52** ✅ |
| `--rs-danger` | `#ff5468` | 6.31 | 5.95 | 5.58 | 5.12 | **5.12** ✅ |
| `--rs-warning` | `#ffb62e` | 11.24 | 10.62 | 9.94 | 9.13 | **9.13** ✅ |
| `--rs-success` | `#2ee6a8` | 12.20 | 11.52 | 10.79 | 9.90 | **9.90** ✅ |

边框（结构可见性，非文字）：

| token | 值 | vs void | vs panel | vs card | **最差** |
|---|---|---|---|---|---|
| `--rs-border-subtle` | `#243352` | 1.57 | 1.48 | 1.39 | **1.39**（原 `#1a2744` 仅 **1.18**，卡上几乎看不见） |
| `--rs-border-strong` | `#314970` | 2.17 | 2.05 | 1.92 | **1.92** |

### 2.3 亮色（`html.light`）

| token | 值 | vs page `#eef2f8` | vs panel/card/elevated `#ffffff` | vs 斑马 `#f6f8fc` | **最差** |
|---|---|---|---|---|---|
| `--rs-text-primary` | `#0b1220` | 16.67 | 18.72 | 17.61 | **16.67** ✅ |
| `--rs-text-secondary` | `#3f5068` | 7.31 | 8.21 | 7.72 | **7.31** ✅ |
| `--rs-text-tertiary` | `#5b6b80` | 4.84 | 5.44 | 5.12 | **4.84** ✅（紧） |
| `--rs-text-placeholder` | `#7a879a` | 3.25 | 3.65 | 3.43 | **3.25**（仅占位，豁免） |
| `--rs-accent` | `#1d5fd0` | 5.19 | 5.83 | 5.49 | **5.19** ✅ |
| `--rs-danger` | `#c62b3c` | 4.90 | 5.51 | 5.18 | **4.90** ✅ |
| `--rs-warning` | `#96500a` | 5.42 | 6.09 | 5.73 | **5.42** ✅ |
| `--rs-success` | `#0f7a52` | 4.76 | 5.35 | 5.03 | **4.76** ✅ |

边框（**本条是「亮色偏洗白」的主因**）：

| token | 值 | vs page | vs white | **最差** | 原值 | 原值最差 |
|---|---|---|---|---|---|---|
| `--rs-border-subtle` | `#b9c6d8` | 1.54 | 1.73 | **1.54** | `#d4dbe6` | 1.24 ✗ |
| `--rs-border-strong` | `#94a3b8` | 2.28 | 2.56 | **2.28** | `#a8b8cf` | 1.6 |

### 2.4 本轮相比上一稿改正了 5 处

用户指出的 4 个数确实是我取错背景（混用了 `void` 和面板/白卡）。逐条对账：

| 项 | 上一稿 | 实际 | 上一稿错在哪 | 现取值 |
|---|---|---|---|---|
| 暗 正文 | 16.0 | **16.91**（vs void）/ 13.73（vs elevated，最差） | 我对着 `#0c131f` 算，但报的时候写成「正文」缺背景 | 13.73 起验收 |
| 亮 正文 | 18.7 | **16.67**（vs page，最差） | 我只报了对白卡的 18.72，漏了最暗的 page | 16.67 |
| 亮 二级 | 8.2 | **7.31**（vs page，最差） | 同上，只报白卡 | 7.31 |
| 亮 交互 | 5.8 | **5.19**（vs page，最差） | 同上 | 5.19 |
| **亮 进行中** | 4.7 | **4.14**（vs page） | **真错**：`#b06000` 在最暗背景上不合格，上一稿没跑全矩阵所以没看见 | 改 `#96500a` → **5.42** |

### 2.5 改造前的实测证据（用来对准「哪句话是哪个数」）

| 现状 | 值 | 最差 | 结论 |
|---|---|---|---|
| 暗 `--rs2-text-secondary #6b7fa0` | void 4.63 / panel 4.40 / card 4.01 | **4.01** | 卡片上已低于 4.5 |
| 暗 `--rs2-text-muted #3e5170` | void 2.35 / panel 2.23 / card 2.03 | **2.03** | 「区块标题被背景吃掉」 |
| 亮 `--rs2-text-secondary #4a5e7a` | page 6.17 / white 6.62 | 6.17 | 二级文字其实合格 |
| 亮 `--rs2-text-muted #8b9bb5` | page 2.63 / white 2.82 | **2.63** | 「亮色洗白」的真凶是它 |
| 亮 `--rs2-border #d4dbe6` | white 1.39 / page 1.30 | **1.30** | 「边框过淡、结构看不出」 |

> 修正一个归因：亮色「二级文字对比度不足」其实不成立（6.17 是够的），真问题是 **muted 层（空态/表头/辅助）2.63** 和 **边框 1.30**。第 1 批按这个改，不把合格的颜色也一起推翻。

### 2.6 其余四组 scale

- **间距**：`2 4 6 8 12 16 20 24 32 40 48`（4 的倍数，禁止 5/7/9/11/13）
- **字号**：`11`（区块标签，mono + 大写 + 0.08em 字距）/ `12.5`（元信息）/ `14`（正文，`line-height 1.55`）/ `16`（h3）/ `20`（h2）/ `28`（指标数）/ `34`（大屏指标）
- **圆角**：`0`（面板，工业直角）/ `2`（标签、输入）/ `4`（按钮、卡片）/ `6`（弹窗）
- **动效**：`120 / 180 / 280 ms`；进 `cubic-bezier(.2,0,0,1)`，出 `cubic-bezier(.4,0,1,1)`（出 = 进的 60~70%）；`prefers-reduced-motion: reduce` 全部归零
- **层级**：`dropdown 100 / sticky 80 / modal 200 / toast 400`

---

### 2.7 前景色（on-*）：修掉一个没人提的对比度洞

原皮肤给所有主按钮写死 `color: #fff`，而暗色主色是**亮蓝**。白字压亮蓝 = **2.33:1**，不达标。
所以新增一整套「前景色」token，按背景明度反选：

| token | 暗色 | 在对应底色上 | 亮色 | 在对应底色上 |
|---|---|---|---|---|
| `--rs-on-accent` | `#070b12` | **8.03:1**（白字只有 2.33） | `#ffffff` | **5.83:1** |
| `--rs-on-danger` | `#070b12` | **5.80:1**（白字 3.20） | `#ffffff` | **5.51:1** |
| `--rs-on-warning` | `#070b12` | **11.24:1** | `#ffffff` | **6.09:1** |
| `--rs-on-success` | `#070b12` | **12.20:1** | `#ffffff` | **5.35:1** |
| `--rs-on-info` | `#070b12` | **12.41:1** | `#ffffff` | **4.86:1** |

规则：**亮底用深字、深底用白字**，不要一律白字。这一条同时解决了
「主按钮在暗色下看着发虚」的观感问题（白字边缘会和亮蓝底混在一起）。

---

## 3. 第 1 批交付：设计系统

### 3.1 文件

| 文件 | 行数 | 作用 |
|---|---|---|
| `assets/ds/_tokens.scss` | 418 | **唯一**允许裸色值的文件：L1 原始层 → L2 语义层 → 兼容别名 → EP 变量桥 |
| `assets/ds/_reset.scss` | 178 | reset / 排版 / 滚动条 / 焦点环 / reduced-motion |
| `assets/ds/_panel.scss` | 348 | 卡片·面板·指标卡·页内 tab·步骤条·时间线 |
| `assets/ds/_table.scss` | 178 | 表格（hover 不改字色、表头 tertiary、空插槽契约） |
| `assets/ds/_badge.scss` | 199 | 严重度 5 档 + 运行状态 6 态 + 计数徽标 |
| `assets/ds/_button.scss` | 182 | 按钮 3 层级 × 3 尺寸 + focus-visible + on-* 前景色 |
| `assets/ds/_form.scss` | 241 | 表单/字段/输入/选择/复选/开关 + 两栏栅格 |
| `assets/ds/_dialog.scss` | 197 | 弹窗 3 宽档 + 危险变体 + 抽屉 + 确认框 + toast |
| `assets/ds/_state.scss` | 310 | **四态容器** + 骨架屏 + 长操作进度 + 进度条 |
| `assets/ds/index.scss` | 19 | 入口（规定的加载顺序） |
| `components/ui/RsState.vue` | 157 | 四态唯一入口（空/载/错/有数据） |
| `components/ui/RsProgress.vue` | 142 | 长操作：阶段 + 已用 + 预计剩余 + 日志尾 + 可离开 |
| `components/ui/RsField.vue` | 41 | 表单字段壳（错误位固定 18px 不抖动） |
| `components/ui/index.js` | 5 | 统一出口 |
| `assets/main.scss` | 26 | **345 行 → 26 行**（只剩 `@use './ds/index'` + 去向说明） |
| `assets/steel-intel.scss` | 481 | 291 行（单行密集写法）→ 481 行（一行一属性展开）。**只保留外壳布局**，组件皮肤全部移出到 ds/ |
| `main.js` | 41 | 调整 import 顺序 + 注释说明 |

本批**不改任何页面 .vue**。

### 3.2 main.scss 那 345 行去了哪里

| 原内容 | 去向 |
|---|---|
| `--rs-*` 暗/亮两套变量 | `_tokens.scss`（升级为三层 + 补齐 20 个语义位） |
| `*` / `body` / `code` / 滚动条 / 响应式 | `_reset.scss` |
| `.card` `.stat-grid` `.stat-card` `.onboard-step` | `_panel.scss`（合并了 steel-intel 里的重复定义） |
| `.severity-badge` | `_badge.scss`（与 `.v2-sev` 合成一份） |
| Element Plus 全量皮肤 | 拆进 `_table/_badge/_button/_form/_dialog/_state/_panel`，按组件归类 |
| `.layout` `.sidebar` `.main-content` `.search-*` `.terminal-*` `.glow-*` | **删除**（全站 0 引用，V1 死壳） |

### 3.3 硬编码逃逸基线

| 范围 | 本批前 | 本批后 | 目标 |
|---|---|---|---|
| `ds/*.scss`（除 `_tokens.scss`） | — | **0** | 0 |
| `main.scss` / `steel-intel.scss` | 大量 | **0** | 0 |
| `components/ui/*.vue` | — | **0** | 0 |
| `_tokens.scss` | — | **81**（41 个 hex + 40 个 rgba） | 允许（唯一真源） |
| **页面 `.vue`（views + layouts + components）** | **291** | **291**（本批不动） | 第 8 批归零 |

复查命令：

```bash
cd frontend/src
grep -c '#[0-9a-fA-F]\{3,8\}\|rgba(' assets/ds/*.scss assets/main.scss assets/steel-intel.scss
grep -ro '#[0-9a-fA-F]\{3,8\}\|rgba([0-9]' --include=*.vue views/ layouts/ components/ | wc -l
```

### 3.4 四态互斥是怎么保证的

`RsState` 的 `state` 是必填且带 validator 的枚举（`loading|error|empty|ready`），
模板里 `v-if / v-else-if / v-else` 三分支**互斥**，`ready` 才渲染默认插槽。
页面侧没有「自己写一个 `v-if="!list.length"`」的余地，因为：

- 空态文案、引导按钮、错误摘要都收在组件里，手写反而更麻烦；
- 加载遮罩改成了**不透明**（`opacity .92` 的面板色），底下的空态文案透不出来；
- 表格页的契约写进了 `_table.scss` 注释：用了 `el-table` 就只用它的 `#empty` 插槽。

### 3.5 构建记录

```
> redscope-frontend@1.0.0 build
> vite build

vite v6.4.6 building for production...
transforming...
✓ 1831 modules transformed.
rendering chunks...
computing gzip size...
dist/index.html                    0.48 kB │ gzip:  0.34 kB
…（完整输出见 git commit 说明）
✓ built in 2.47s
```

exit 0，无 warning，无 deprecation。

---

## 4. 待补（后续批次填）

- 第 2 批：10 tab → 左侧分组二级导航；导入归档入口
- 第 4 批：TLS/国密探针、越权规则清单
- 第 4/5 批：长操作进度接入（RsProgress）
- 第 8 批：响应式断点、动效收尾、删死代码、清 `--rs2-*` 别名、页面 291 处裸色值归零