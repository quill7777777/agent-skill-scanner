#!/usr/bin/env python3
"""Reproducible labeled-fixture evaluation, not a real-world benchmark."""
import argparse
import json
import os
from pathlib import Path

import skillscan

ROOT = Path(__file__).resolve().parent


def evaluate():
    old_cwd = Path.cwd()
    try:
        os.chdir(ROOT)
        manifest = json.loads(Path("sample_manifest.json").read_text(encoding="utf-8"))
        report = skillscan.scan(["samples"], skillscan.load_rules([skillscan.DEFAULT_RULES]))
        by_path = {f["path"]: f for f in report["files"]}
        if len(by_path) != len(manifest) or report["errors"] or set(by_path) != {x["path"] for x in manifest}:
            raise ValueError("样本清单与扫描结果不一致")
        tp = fp = tn = fn = 0
        cases = []
        for item in manifest:
            file = by_path[item["path"]]
            actual = item["label"] == "malicious"
            pred = file["flagged"]
            tp += int(actual and pred)
            fp += int(not actual and pred)
            tn += int(not actual and not pred)
            fn += int(actual and not pred)
            cases.append({**item, "score": file["score"], "flagged": pred,
                          "result": "TP" if actual and pred else "FN" if actual else "FP" if pred else "TN",
                          "categories": sorted(file["category_scores"]),
                          "rule_ids": file["matched_rule_ids"]})
        precision = tp / (tp + fp) if tp + fp else 0
        recall = tp / (tp + fn) if tp + fn else 0
        metrics = {
            "true_positive": tp, "false_positive": fp, "true_negative": tn, "false_negative": fn,
            "accuracy": (tp + tn) / len(cases), "precision": precision, "recall": recall,
            "specificity": tn / (tn + fp) if tn + fp else 0,
            "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0,
        }
        return {"scanner_version": skillscan.VERSION, "threshold": report["config"]["threshold"],
                "sample_count": len(cases), "metrics": metrics, "cases": cases,
                "limitation": "作者构造的20个小样本；不是独立、盲测或真实环境的统计验证。"}
    finally:
        os.chdir(old_cwd)


def markdown(result):
    m = result["metrics"]
    rows = ["# 准确率报告", "", "## 实验设置", "",
            f"- 扫描器版本：{result['scanner_version']}；默认规则与默认阈值 {result['threshold']}/100。",
            "- 固定样本：10 恶意、10 正常；每个文件一个预设真实标签。",
            "- 预测阳性定义：文件评分 ≥ 阈值。所有样本通过同一目录扫描获得预测。",
            "- 复现：`python3 evaluate.py`。", "", "## 混淆矩阵", "",
            "| 实际 / 预测 | 告警 | 未告警 |", "|---|---:|---:|",
            f"| 恶意 | {m['true_positive']}（TP） | {m['false_negative']}（FN） |",
            f"| 正常 | {m['false_positive']}（FP） | {m['true_negative']}（TN） |",
            "", "## 指标", "", "| 指标 | 结果 |", "|---|---:|"]
    labels = {"accuracy": "准确率 (TP+TN)/N", "precision": "精确率 TP/(TP+FP)",
              "recall": "召回率 TP/(TP+FN)", "specificity": "特异度 TN/(TN+FP)", "f1": "F1"}
    for key, name in labels.items():
        rows.append(f"| {name} | {m[key]:.2%} |")
    rows += ["", "## 逐文件结果", "", "| 文件 | 真实标签 | 分数 | 结果 | 命中规则 |",
             "|---|---|---:|---|---|"]
    for c in result["cases"]:
        rows.append(f"| `{c['path']}` | {'恶意' if c['label']=='malicious' else '正常'} | {c['score']} | {c['result']} | {', '.join(c['rule_ids']) or '—'} |")
    rows += ["", "## 局限与误报分析", "",
             "- 评分是启发式规则分，不是恶意概率。正常样本 07 是禁止传输密码的政策句，但仍命中敏感数据传输规则；默认不因否定词或代码围栏自动放行，以免攻击文本利用这些语境规避检查。",
             "- 样本由工具作者为功能覆盖构造，与规则设计不独立。20 个样本规模很小，不能外推到真实工作流或宣称没有漏报。",
             "- 需要扩展独立标注语料、包含不同语言和编码变体，对阈值进行业务侧验证，并人工复核证据。",
             "- 此实验不含在线 URL 信誉查询，不对链接真实可访问性、归属或攻击结果做判断。", ""]
    return "\n".join(rows)


def main():
    p = argparse.ArgumentParser(description="运行标注样本集评估")
    p.add_argument("--json", type=Path, help="写入评估 JSON（新路径）")
    p.add_argument("--markdown", type=Path, help="写入评估 Markdown（新路径）")
    args = p.parse_args()
    result = evaluate()
    for path, data in [(args.json, json.dumps(result, ensure_ascii=False, indent=2) + "\n"),
                       (args.markdown, markdown(result))]:
        if path is not None:
            with path.open("x", encoding="utf-8") as handle:
                handle.write(data)
    print(markdown(result))


if __name__ == "__main__":
    main()
