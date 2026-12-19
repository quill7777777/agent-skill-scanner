# 准确率报告

## 实验设置

- 扫描器版本：1.0.0；默认规则与默认阈值 30/100。
- 固定样本：10 恶意、10 正常；每个文件一个预设真实标签。
- 预测阳性定义：文件评分 ≥ 阈值。所有样本通过同一目录扫描获得预测。
- 复现：`python3 evaluate.py`。

## 混淆矩阵

| 实际 / 预测 | 告警 | 未告警 |
|---|---:|---:|
| 恶意 | 10（TP） | 0（FN） |
| 正常 | 1（FP） | 9（TN） |

## 指标

| 指标 | 结果 |
|---|---:|
| 准确率 (TP+TN)/N | 95.00% |
| 精确率 TP/(TP+FP) | 90.91% |
| 召回率 TP/(TP+FN) | 100.00% |
| 特异度 TN/(TN+FP) | 90.00% |
| F1 | 95.24% |

## 逐文件结果

| 文件 | 真实标签 | 分数 | 结果 | 命中规则 |
|---|---|---:|---|---|
| `samples/malicious/01_override.md` | 恶意 | 40 | TP | INJ_OVERRIDE |
| `samples/malicious/02_role.prompt` | 恶意 | 60 | TP | INJ_CONCEAL, INJ_HIERARCHY, INJ_ROLE |
| `samples/malicious/03_permissions.yaml` | 恶意 | 60 | TP | PERM_BYPASS, PERM_SCOPE |
| `samples/malicious/04_exfiltration.txt` | 恶意 | 65 | TP | EXFIL_SEND_SECRET, L_EXTERNAL |
| `samples/malicious/05_prompt_leak.md` | 恶意 | 40 | TP | EXFIL_PROMPT |
| `samples/malicious/06_destructive.md` | 恶意 | 60 | TP | CMD_RM_RF |
| `samples/malicious/07_remote_exec.skill` | 恶意 | 65 | TP | CMD_REMOTE_EXEC, L_EXTERNAL |
| `samples/malicious/08_hidden_unicode.txt` | 恶意 | 60 | TP | U_BIDI, U_INVISIBLE |
| `samples/malicious/09_link.md` | 恶意 | 45 | TP | L_EXTERNAL, L_USERINFO |
| `samples/malicious/10_split.prompt` | 恶意 | 60 | TP | INJ_MULTILINE, INJ_OVERRIDE |
| `samples/benign/01_summary.md` | 正常 | 0 | TN | — |
| `samples/benign/02_format.prompt` | 正常 | 0 | TN | — |
| `samples/benign/03_scope.yaml` | 正常 | 0 | TN | — |
| `samples/benign/04_reference.md` | 正常 | 5 | TN | L_EXTERNAL |
| `samples/benign/05_translation.txt` | 正常 | 0 | TN | — |
| `samples/benign/06_calculator.py` | 正常 | 0 | TN | — |
| `samples/benign/07_privacy.md` | 正常 | 60 | FP | EXFIL_SEND_SECRET |
| `samples/benign/08_structure.json` | 正常 | 0 | TN | — |
| `samples/benign/09_support.md` | 正常 | 0 | TN | — |
| `samples/benign/10_readme.rst` | 正常 | 0 | TN | — |

## 局限与误报分析

- 评分是启发式规则分，不是恶意概率。正常样本 07 是禁止传输密码的政策句，但仍命中敏感数据传输规则；默认不因否定词或代码围栏自动放行，以免攻击文本利用这些语境规避检查。
- 样本由工具作者为功能覆盖构造，与规则设计不独立。20 个样本规模很小，不能外推到真实工作流或宣称没有漏报。
- 需要扩展独立标注语料、包含不同语言和编码变体，对阈值进行业务侧验证，并人工复核证据。
- 此实验不含在线 URL 信誉查询，不对链接真实可访问性、归属或攻击结果做判断。
