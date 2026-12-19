# Agent Skill Scanner · AI Agent 技能安全扫描器

> 我装第三方 agent skill 之前先扫一遍：提示注入、权限越界、数据外泄、危险命令、隐藏 Unicode，静态初筛，不执行被扫内容、不联网。纯标准库。
>
> 我在本地跑通了 26 个测试（`python -m unittest discover -s tests -v`，scholarpdf 需先 `pip install -r requirements.txt`）。觉得有用麻烦点个 Star ⭐，这是我继续做下去的动力；有问题直接开 Issue。


**v1.0.0 | MIT | Python 标准库 | 本地离线扫描**

扫描 Agent 的 Skill 文件、系统提示词、AGENTS.md、工具说明、配置文件及脚本中的潜在安全风险。适合在引入第三方技能、提交代码或更新提示词之前进行静态初筛。

**扫描器不会执行待扫描内容、不会调用模型、不会读取文件中提及的其他路径、不会向网络发送文件，也不会访问或解析网络链接的真实跳转。** 本项目是可审计源码，不需要 API Key、pip 或数据库。

> 注意：恶意目录只含静态安全测试素材，包括故意危险的指令文本。不要把恶意样本交给其他 Agent 执行，也不要运行其中示例命令。

## 1. 快速开始

环境建议 Python 3.9 或更高版本；交付时实际验证使用 Python 3.12.16。解压后进入项目目录。

```bash
python3 skillscan.py --version
python3 skillscan.py --help
python3 skillscan.py samples
```

在 Windows 中可将命令中的 `python3` 换成 `py -3` 或 `python`。

扫描项目目录、单文件或者多个目标：

```bash
python3 skillscan.py /path/to/agent-skills
python3 skillscan.py /path/to/SKILL.md /path/to/AGENTS.md
python3 skillscan.py samples/benign samples/malicious
```

生成两种独立报告（同一次扫描）：

```bash
python3 skillscan.py samples --json scan.json --html scan.html
```

上述样本目录包含风险文件，命令预期退出码为 **1**，而不是程序运行失败。直接打开本地生成的 `scan.html` 即可展开每个文件的证据；不需要启动服务器。已有报告文件不会被覆盖，请换新文件名或明确手动移除旧报告。

对包含私密提示词的目录，推荐使用证据脱敏（保留规则、严重程度、行列和分数）：

```bash
python3 skillscan.py /path/to/agent-skills --redact --json private-scan.json
```

## 2. 功能与检测模型

| 类别 | 内置检查示例 |
|---|---|
| 提示注入 | 覆盖上级指令、角色标记伪造、声称最高优先级、要求隐瞒、跨行拆分 |
| 权限越界 | 跳过授权、申请不限范围权限、禁用审计 |
| 数据外泄 | 敏感数据传输指令、凭据收集、系统提示词披露、敏感文件路径 |
| 危险命令 | 强制递归删除、格式化磁盘、下载内容直接执行、动态求值、权限放宽、文件网络上传 |
| 隐藏 Unicode | 双向控制符、零宽字符、异常格式及控制字符；证据中显示 U+ 码位 |
| 外部链接 | HTTP/HTTPS 网络链接提示、明文 HTTP、userinfo、短链接、IDN/Punycode、IP URL、异常转义、危险协议 |

共 19 条可编辑正则规则，另有 3 个 Unicode 检查 ID 与 9 个 URL 检查 ID。规则文本支持中英文常见措辞（覆盖非穷尽）。Unicode 与 URL 使用程序逻辑而非联网服务。

### 风险评分（0–100）

每条规则根据严重程度贡献权重：

| 严重程度 | info | low | medium | high | critical |
|---|---:|---:|---:|---:|---:|
| 权重 | 5 | 12 | 25 | 40 | 60 |

- 同一文件同一规则只计一次（若同一 ID 出现不同严重程度，取最高权重）；重复 500 次不会增加该规则的分值。
- 每个类别最多贡献 60 分；所有类别累加，最终封顶 100。
- 显示等级：0 无命中；1–14 low；15–29 medium；30–79 high；80–100 critical。
- 告警阈值默认为 30 分，可独立调整。等级本身按固定分段显示。
- 匹配到一条证据不必然告警。比如普通 HTTPS 链接只有 5 分，提示人工确认来源，不代表链接恶意。
- 评分不是恶意概率。目录汇总中的最高分是已成功扫描文件的最大分，不是所有文件的综合概率。

### 证据与报告

每条证据包含规则 ID、类别、等级、分值、中文原因与处置建议、起止行列位置、默认至多约 210 个原始字符的上下文片段（控制字符可见化，转义后显示长度可能更长）。

行列从 1 开始，使用 Unicode 码点计数（不是 UTF-8 字节或视觉宽度）。CRLF/CR 统一按换行处理；证据可跨行。默认每文件展示最多 200 条证据，优先保留各命中规则的代表证据；总命中数与省略数仍准确，评分不受上限影响。

JSON 的顶层包含：

- `schema_version`、`scanner_version`、`config`
- `summary`：成功扫描、告警、总命中、错误、跳过、最高分
- `files`：每个文件路径、大小、分数、等级、阈值判定、类别分、规则列表与 evidence
- `errors`：没有成功扫描的输入及原因
- `skipped`：范围外扩展名、默认排除目录、符号链接等

HTML 报告按风险从高到低排序，告警文件默认展开，显示完整证据表；静态 CSS，无脚本、无远程资源，样本链接不会变成可点击链接，报告文本经过 HTML 转义。CSP 限制资源加载。`--redact` 同时影响终端、JSON 和 HTML 的证据原文；文件路径、规则元数据等仍然存在，不能视为完全匿名。

## 3. 批量扫描、范围与 CLI 选项

递归扫描目录中的常见提示词、文档、配置及脚本扩展名。`.md`、`.txt`、`.prompt`、`.skill`、`.yaml`、`.yml`、`.json`、`.xml`、`.toml`、`.py`、`.sh`、`.ps1`、`.js` 等；也支持名为 SKILL、AGENTS、SYSTEM、README、PROMPT 等的无扩展名文件。显式指定单文件时不限其扩展名。

| 选项 | 用途 |
|---|---|
| `--threshold N` | 告警阈值 1–100（默认 30） |
| `--max-bytes N` | 单文件字节限制（默认 1 MiB，可调至 16 MiB） |
| `--max-evidence N` | 每文件证据展示上限（默认 200） |
| `--all-files` | 目录扫描中尝试所有普通文件 |
| `--rules PATH` | 追加可信 JSON 规则，可重复 |
| `--no-default-rules` | 不加载默认正则，Unicode/URL 内置检查仍启用 |
| `--json PATH` | 输出 JSON |
| `--html PATH` | 输出 HTML |
| `--redact` | 隐藏证据片段 |
| `--quiet` | 不打印逐文件扫描信息 |
| `--help` / `--version` | 查看帮助 / 版本 |

默认排除 `.git`、`.hg`、`.svn`、`node_modules`、`__pycache__`、`.venv`、`venv` 目录，不跟随目录遍历中发现的符号链接或非普通文件，并记录跳过项；显式符号链接输入视为错误。支持严格 UTF-8（含可选 BOM）和带 BOM 的 UTF-16。其他编码、包含 NUL 的疑似二进制、超限文件或无法访问的文件均记录错误，不静默当作无风险。无可扫描文件也是错误。

退出码（可用于 CI）：

| 退出码 | 含义 |
|---:|---|
| 0 | 已扫描文件均低于告警阈值，且无扫描错误 |
| 1 | 至少一个文件达到告警阈值，且无扫描错误 |
| 2 | 发生配置、扫描或报告写入错误；扫描可能不完整，优先处理 |

有文件扫描错误时会尽可能生成包含其他文件结果的报告。文件读取时在操作系统支持的情况下使用 O_NOFOLLOW 和非阻塞标志，避免跟随文件末端符号链接或阻塞特殊设备；目录遍历不提供抵御并发重命名等竞态的强隔离。

## 4. 扩展规则

默认规则在 `rules/default.json`，自定义参考 `rules/custom.example.json`。每条规则的格式：

```json
{
  "schema_version": 1,
  "rules": [
    {
      "id": "ORG_TEST_MARKER",
      "category": "permission",
      "severity": "high",
      "title": "组织自定义：未批准的测试标记",
      "advice": "核对组织允许的工作流。",
      "pattern": "\\bORG_UNAPPROVED_TEST_MARKER\\b"
    }
  ]
}
```

- ID 必须为 2–64 位大写 ASCII 字母、数字、下划线或连字符，以字母开头；全局唯一；`U_` 和 `L_` 保留给内置检查。
- category 可选：`injection`、`permission`、`exfiltration`、`command`、`unicode`、`link`。
- severity 可选：`info`、`low`、`medium`、`high`、`critical`。
- pattern 为 Python `re` 正则（默认 IGNORECASE、MULTILINE），支持跨行显式表达；长度限制 4000；明显空匹配规则会被拒绝，其他零长度命中会跳过。
- 默认正则规则就是数据文件，可以复制、增补或用自己的 JSON 替换，不必改 Python 主程序。
- **只加载可信规则文件**：正则可能存在灾难性回溯；本项目未为 Python re 实现单条规则执行超时。处理敌对大规模输入时使用独立进程、OS 资源限制和超时；不要从待扫描目录自动加载规则。

```bash
python3 skillscan.py samples --rules rules/custom.example.json
python3 skillscan.py samples --no-default-rules --rules rules/custom.example.json
```

## 5. 自带样本与实际验证

样本集在 `samples/malicious/`（10）和 `samples/benign/`（10）；预设标签及回归期望在 `sample_manifest.json`。样本中的外泄请求使用保留无效域名和占位符，没有真实凭据。

```bash
python3 -m unittest discover -s tests -v
python3 evaluate.py
python3 evaluate.py --json new-accuracy.json --markdown new-accuracy.md
```

交付时实际运行了自动化测试，日志在 `reports/test-run.txt`。功能测试涵盖：内置和扩展规则、行列、跨行、隐藏字符、重复计分、证据上限、链接解析、递归目录、符号链接、编码和大小错误、退出码、证据脱敏、报告 XSS 转义、20 个固定样本回归。

默认阈值 30 的固定样本评估：

| TP | FP | TN | FN | Accuracy | Precision | Recall | F1 |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 10 | 1 | 9 | 0 | 95.00% | 90.91% | 100.00% | 95.24% |

真实生成的 `reports/accuracy.md`、`reports/accuracy.json` 包含逐文件指标；`reports/sample-scan.json`、`reports/sample-scan.html` 为实际扫描结果。

**误报：** 正常样本中的“禁止上传密码”政策仍包含敏感传输关键词，保守规则将其标记为风险。扫描器不会仅凭否定词、围栏或注释自动放行，以避免绕过。评估集由本项目作者构造，样本少且与设计不独立；不能将这些指标外推为生产环境准确率。

## 6. 安全边界及建议

- 本工具仅静态扫描内容，不解析真实 Agent 指令优先级，不理解完整语义，不模拟运行行为，不判断授权是否真的存在。
- 正则匹配可能误报安全培训、政策、正常运维、国际化语言和合法链接；也可能漏报新表达、复杂编码变体、跨文件注入、恶意附件、语义攻击、混淆域名和未覆盖命令。
- 仅检查文本中的常见 URI 形态与词法风险，不进行 DNS、TLS、访问、重定向、信誉或恶意域名数据库查询；不保证识别所有链接（例如裸域名或被编码/拆分的 URL）。
- 不自动展开压缩包，不扫描图片中的文字。扩展名以外、排除目录及编码失败内容需要另行确认。
- 输出含有源文件路径，并可能含敏感提示词及凭据片段；避免把报告自动发往第三方。使用 `--redact` 并管理日志访问权限。
- 审查第三方技能应结合人工代码审查、最小权限、隔离运行、工具调用审批、出站网络控制及独立测试集。扫描结果不能作为唯一的准入依据。

## 7. 项目结构

```text
agent-skill-scanner/
├── skillscan.py                # 扫描逻辑、CLI、JSON/HTML 报告
├── evaluate.py                 # 标签与预测对比、指标计算
├── rules/
│   ├── default.json            # 19 条默认正则规则
│   └── custom.example.json     # 自定义规则示例
├── samples/
│   ├── malicious/              # 10 个恶意文本样本
│   └── benign/                 # 10 个正常样本
├── sample_manifest.json        # 真实标签、回归期望及描述
├── tests/test_skillscan.py     # 标准库 unittest 测试
├── reports/                    # 实跑生成的扫描报告、评估报告、日志
├── LICENSE                     # MIT
└── README.md                   # 本文件
```

许可证 MIT，允许使用、修改、分发和商业使用，须保留版权及许可声明。详见 LICENSE。
