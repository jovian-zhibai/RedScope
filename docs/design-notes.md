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

---

## 4. 第 2~8 批：铺到 31 个页面

### 4.1 设计系统在本轮的二次校准（commit 2 附带）

第 1 批之后按「现代化」的要求又调了三处，都属于**机制层**，页面因此受益：

| 改动 | 原来 | 现在 | 为什么 |
|---|---|---|---|
| 亮色底色 | 整屏 `#eef2f8` + 白卡 = 一片白 | 页面冷灰纸 `#eaeff6`、卡片白、面板 `#f3f7fb` | 你说的「洗白」不是对比度不足，是**没有明度层次**。纸要有纸的颜色 |
| 卡片浮起 | 只靠 1px 边框 | 暗色 `inset 0 1px 0 rgba(255,255,255,.045)` 内高光；亮色 2px 双层轻投影 | 暗色里加粗边框会更脏，加一道顶部高光最省 |
| 表头 | mono + 全大写 + 字距 | 无衬线 12.5px / 600 / 句首大写 | 中文表头本来没有大小写，英文列名 CAPS 反而更难扫读 |

CSS 变量桥（第 1 批加的）在这里开始收利息：日期选择器、级联、气泡确认这些没单独定制的
Element Plus 组件，自动跟着 `--rs-*` 走，不需要逐页覆盖。

### 4.2 页面通用零件收进设计系统

19 个页面反复出现同一批小结构，之前各写一份 scoped 样式 —— 这正是「同一块东西
在 A 页 14px、B 页 12px」的返潮路径。现在统一进 `_panel.scss`：

`.rs-mini-strip / .rs-mini`（派生指标条）、`.rs-cell-stack`（主值 + 次要说明）、
`.rs-fact-grid / .rs-fact`（详情键值格）、`.rs-toolbar`、`.rs-code`、`.rs-hint`、
`.rs-engine-tag`、`.rs-section`、`.rs-page-head`。

### 4.3 逐页记录

**核心 3 页**

| 页面 | 改了什么 | 差异 |
|---|---|---|
| 态势总览 | 4 个指标卡改为「大数字 + 派生副指标」；漏洞卡加严重度分布条（纯 CSS，不引新图表库）；修复率加进度轨；主体分「最新漏洞 / 运行扫描」两栏；服务状态从 4 张小卡改为带语义色条的网格 | 原来 45–55% 是死黑留白，现在每块都有内容或有引导；服务灯不再只是三个点，而是「名称 + 状态文字 + 左侧色条」 |
| 项目管理 | 顶部加 4 个派生指标（总数 / 进行中 / 授权 30 天内到期 / 已完成）；新增关键词搜索 + 模式筛选；授权截止日临近变琥珀、过期变红；模板选择改成可选中的卡片列表 | 原来没有任何筛选，项目一多就得翻页找。授权到期是合规风险，现在第一屏就能看到 |
| 项目详情 | **10 个横排 tab → 左侧三组二级导航**（侦察域 / 作战域 / 交付域）；tab 状态写进 `?tab=`，可分享可刷新；新增「导入归档」入口；报告生成改为 `RsProgress`（阶段 + 已用 + 预计剩余）；ATT&CK 热力图改成按战术色块 | 横排 10 项在 1280 宽下必然换行或截断。分组依据是「什么时候用」，不是「什么类型」。导入归档补的是「能导出不能恢复」这个洞 |

**项目详情 10 个 tab 的分组**（这是本轮最重要的一个结构决定）：

```
侦察域   资产 · 授权边界 · 网络拓扑        ← 进来先看有什么、能碰什么
作战域   扫描 · 攻击链 · 漏洞 · 作战&测试 · 工作Session   ← 干活的地方，最常用
交付域   报告 · ATT&CK                     ← 收尾看结果
```

**项目内页**

| 页面 | 改了什么 |
|---|---|
| 资产 | 补 loading / 失败 / 空态三态；顶栏 3 个派生指标（总数 / 存活 / 范围外）；存活与范围从 emoji 改为状态块；详情抽屉改键值格 |
| 扫描 | 补三态；进度列改成「百分比 + 条形 + 目标计数」；详情抽屉运行中用 `RsProgress`（阶段按耗时估算：端口探测→漏洞验证→整理结果）；失败态的「点击看原因」保留 |
| 漏洞 | 补三态 + `#empty` 契约；顶部指标条加修复率；工具栏加总数；「已验证」从 ✅⏳ 改为状态块；**复测队列、批量标记待复测、批量标记已修复/误报全部保留原样** |
| 作战管理 | 补标题区与 loading；代理状态、已控主机状态、凭据是否已破解从 emoji 改为语义状态块；**「检查复用」按钮与逻辑完整保留** |

**全局列表 3 页**：三页统一成同一种结构（页头 + 指标条 / 工具栏 + 表格 + `RsState` 空态），
并删掉了「表格内置空态 + 外面再挂 `el-empty`」的重复。

**专项检测 7 页**

| 页面 | 改了什么 |
|---|---|
| 合规检测（基线） | 拆成「等保基线 / TLS 国密」两段。**TLS 探针是本轮补的缺口**：输入域名或 IP，出证书主体、到期时间、签名算法、是否国密，并把完整返回原样展示便于截图留证；另有内置 OID 对照表 |
| API 越权 | 补**规则清单抽屉**（本轮第二个缺口）：能看到平台到底检了什么规则、判定等级 |
| 移动应用 | 静态分析加 `RsProgress`（120 秒超时，说明在解包/扫密钥/比对规则） |
| 告警分析 / 日志分析 / AI 暴露面 / 供应链 | 页头统一；输入区与结果区一致化；表格与状态块套设计系统 |

**测试验证 4 页**：靶场自检改用 `RsProgress`（起容器 → 真扫一轮 → 收结果 → 清理容器，2–5 分钟，
超 30 秒提示可离开），把原来那句手写的「请勿关闭页面」替换掉；手工测试的 5 处 `el-empty`
全部换成带引导的 `RsState`。

**配置工具 7 页**：插件与漏洞情报补 loading / 失败 / 空态（工具管理里 ✅❌ 改状态块）；
报告模板、系统设置、个人资料、反弹 Shell、AI 助手统一页头与表单密度。

**壳与异常页**：侧栏从「hover 才展开」改为**默认展开 216px + 按钮收起**，状态存 localStorage ——
原来的 hover 展开会导致「想点二级项，鼠标一动侧栏缩回去」，切页面时经常误触；
登录页把失败原因从 toast 改为**常驻内联提示**（toast 会消失，用户回头就不知道为什么没进去）；
404 页去掉了一堆未定义的 `--rs2-*` 变量和整页等宽字体。

### 4.4 硬编码逃逸：104 → 0

页面 scoped 样式里的裸色值（旧 GitHub-dark 调色板）按语义映射到 token：

```
#8b8d98 → --rs-text-secondary     #f85149/#e5484d → --rs-danger
#2a2f3a/#263040 → --rs-border-subtle   #f5a623/#d29922 → --rs-warning
#30a46c → --rs-success            #58a6ff/#3498db → --rs-accent
#11151c → --rs-bg-inset           #0d1117 → --rs-bg-void
```

现在全站除 `_tokens.scss` 外**零裸色值**（`grep -rnoE '#[0-9a-fA-F]{3,8}'` 唯一的误报
来自 `<template #default>` 的 `#defa`）。

同时清掉 33 处把 emoji 当功能图标的用法（🟢🔴✅❌⏳）—— emoji 在不同系统上渲染不一致，
而且依赖颜色单独传达状态。现在全部是「形状 + 文字」双编码的状态块。

### 4.5 顺手修掉的真实 bug

- `Projects.vue` 的 `loadProjects()` **缺 `finally { loading = false }`**：请求成功后
  加载遮罩永远盖着。这是本轮读代码时发现的，不是设计问题。
- `NetworkTopology` 里 ECharts 节点写死 `#1e2c47`（和背景差 1.4:1，真上数据必糊），
  改为读 token 的实际色值（图表 API 不吃 `var()`，必须 `getComputedStyle` 取值）。

### 4.6 没做到位的（如实记）

1. **四个状态铺得不够均匀**。核心 3 页 + 项目内 4 页 + 全局列表 3 页 + 插件 / 情报 / 靶场是
   真正的四态接入（`RsState` + `loadError`）；其余工具类页面（告警、日志、AI 暴露面、
   供应链、LLM 测试）只有 loading + toast 报错，失败后表格仍会显示空 —— 与「失败不能
   伪装成没数据」的要求还差一步。原因是这些页面本身没有列表，失败是「分析失败」而不是
   「没数据」，但严格讲仍应补。
2. **响应式只做了 1280 / 900 两档断点**，1680 宽屏下部分内容区会偏窄（`rs-proj-body`
   的 188px 侧导 + 内容区在大屏上留白偏多）。
3. **没有在浏览器里逐页点过**。本轮保证的是构建通过、类型/模板无报错、接口调用点未减少；
   观感需要你按 `design-acceptance.md` 那张表过一遍。
4. **动效只做了 hover / 展开 / 进度条**，没做页面切换过渡（需要改 `router-view` 结构，
   风险高于收益，留给需要时再做）。
5. `Operations` 与 `ManualTesting` 的 tab 还是 `el-tabs` 横排，没像项目详情那样做左侧导航 ——
   它们分别只有 6 个和 4 个 tab，横排还放得下。

## 5. 待补（后续批次填）

- 第 2 批：10 tab → 左侧分组二级导航；导入归档入口
- 第 4 批：TLS/国密探针、越权规则清单
- 第 4/5 批：长操作进度接入（RsProgress）
- 第 8 批：响应式断点、动效收尾、删死代码、清 `--rs2-*` 别名、页面 291 处裸色值归零