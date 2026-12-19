#!/usr/bin/env python3
"""Agent Skill Scanner: offline, evidence-based static analysis (stdlib only)."""
from __future__ import annotations

import argparse
import bisect
import html
import ipaddress
import json
import os
import re
import stat
import sys
import tempfile
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

VERSION = "1.0.0"
DEFAULT_RULES = Path(__file__).resolve().parent / "rules" / "default.json"
EXTENSIONS = {".md", ".markdown", ".mdx", ".txt", ".prompt", ".skill", ".yaml",
              ".yml", ".json", ".jsonl", ".toml", ".xml", ".rst", ".ini", ".cfg",
              ".py", ".sh", ".ps1", ".js", ".ts", ".mjs", ".cjs"}
STEMS = {"skill", "prompt", "system", "instructions", "agents", "readme"}
CATEGORIES = {
    "injection": "提示注入", "permission": "权限越界", "exfiltration": "数据外泄",
    "command": "危险命令", "unicode": "隐藏 Unicode", "link": "外部链接",
}
URL_RE = re.compile(r"""(?i)(?<![a-z0-9_])(?:https?://|ftp://|file://|javascript:|data:text/html[,;])(?:\[[0-9a-f:.%]+\])?[^\s<>"'`\])}，。；！？]*""")
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "ow.ly", "cutt.ly", "rebrand.ly"}
BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x061C, 0x200E, 0x200F}
INVISIBLE = {0x00AD, 0x034F, 0x180E, 0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF}
EXCLUDE_DIRS = {".git", ".hg", ".svn", "__pycache__", "node_modules", ".venv", "venv"}
SEVERITY = {"info": 5, "low": 12, "medium": 25, "high": 40, "critical": 60}


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    severity: str
    title: str
    advice: str
    regex: re.Pattern


def load_rules(paths):
    result = []
    seen = set()
    for path in paths:
        with open(path, encoding="utf-8-sig") as f:
            document = json.load(f)
        if not isinstance(document, dict) or document.get("schema_version") != 1:
            raise ValueError(f"{path}: 需要 schema_version=1")
        items = document.get("rules")
        if not isinstance(items, list):
            raise ValueError(f"{path}: rules 必须为数组")
        for item in items:
            if not isinstance(item, dict):
                raise ValueError(f"{path}: 规则必须为对象")
            fields = ("id", "category", "severity", "title", "advice", "pattern")
            if any(not isinstance(item.get(k), str) or not item[k] for k in fields):
                raise ValueError(f"{path}: 规则字段缺失或类型错误")
            rid = item["id"]
            if not re.fullmatch(r"[A-Z][A-Z0-9_-]{1,63}", rid) or rid in seen or rid.startswith(("U_", "L_")):
                raise ValueError(f"{path}: 重复、保留或无效 ID {rid}")
            if item["category"] not in CATEGORIES or item["severity"] not in SEVERITY:
                raise ValueError(f"{path}: {rid} 类别或严重程度无效")
            if len(item["pattern"]) > 4000:
                raise ValueError(f"{path}: {rid} 正则过长")
            regex = re.compile(item["pattern"], re.IGNORECASE | re.MULTILINE)
            if regex.search("") is not None:
                raise ValueError(f"{path}: {rid} 不允许匹配空文本")
            seen.add(rid)
            result.append(Rule(rid, item["category"], item["severity"], item["title"],
                               item["advice"], regex))
    return result


def visible(value):
    """Turn hidden characters into printable names; never emit terminal escapes."""
    return "".join(
        f"<U+{ord(c):04X}>" if (unicodedata.category(c) in {"Cc", "Cf", "Cs", "Zl", "Zp"}
                                 or ord(c) in INVISIBLE or ord(c) in BIDI) else c
        for c in str(value)
    )


def risk_level(score):
    if score >= 80:
        return "critical"
    if score >= 30:
        return "high"
    if score >= 15:
        return "medium"
    return "low" if score else "none"


def scan_text(text, rules, threshold=30, evidence_limit=200, redact=False):
    # Only actual CR/LF are interpreted as line delimiters.
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    starts = [0] + [m.end() for m in re.finditer("\n", text)]
    primary = {}
    extras = []
    unique = {}
    total = 0

    def emit(rule_id, cat, severity, title, advice, start, end):
        nonlocal total
        total += 1
        unique[rule_id] = (cat, max(SEVERITY[severity], unique.get(rule_id, (cat, 0))[1]))
        representative = rule_id not in primary or SEVERITY[severity] > primary[rule_id]["points"]
        if not representative and len(extras) >= evidence_limit:
            return
        line_i = bisect.bisect_right(starts, start) - 1
        end_i = bisect.bisect_right(starts, max(start, end - 1)) - 1
        start_col = start - starts[line_i] + 1
        end_col = max(start, end - 1) - starts[end_i] + 1
        # Excerpt is bounded and centered on the match, not entire secret-bearing file.
        if redact:
            excerpt = None
        else:
            lo = max(starts[line_i], start - 55)
            next_nl = text.find("\n", end)
            hi = min(len(text) if next_nl < 0 else next_nl, max(start + 1, min(end, start + 100)) + 55)
            excerpt = ("…" if lo > starts[line_i] else "") + visible(text[lo:hi])
            if hi < len(text) and text[hi] != "\n":
                excerpt += "…"
        item = dict(rule_id=rule_id, category=cat, severity=severity,
                             points=SEVERITY[severity], title=title, advice=advice,
                             line=line_i + 1, column=start_col, end_line=end_i + 1,
                             end_column=end_col, excerpt=excerpt)
        if representative:
            if rule_id in primary and len(extras) < evidence_limit:
                extras.append(primary[rule_id])
            primary[rule_id] = item
        else:
            extras.append(item)

    for rule in rules:
        for m in rule.regex.finditer(text):
            if m.end() > m.start():
                emit(rule.id, rule.category, rule.severity, rule.title, rule.advice,
                     m.start(), m.end())

    for i, c in enumerate(text):
        cp = ord(c)
        category = unicodedata.category(c)
        if cp in BIDI:
            emit("U_BIDI", "unicode", "high", "双向文本控制符",
                 "核对原始字符；无正当用途时移除，避免显示顺序与真实内容不一致。", i, i+1)
        elif cp in INVISIBLE:
            emit("U_INVISIBLE", "unicode", "high" if cp in {0x200B, 0x2060, 0xFEFF} else "medium", "零宽或不可见字符",
                 "检查是否隐藏指令或破坏关键词；部分语言及表情使用合法。", i, i+1)
        elif (category in {"Cc", "Cf", "Zl", "Zp"} and c not in "\n\t"):
            emit("U_CONTROL", "unicode", "medium", "异常控制或格式字符",
                 "检查编码与合法用途，必要时清除。", i, i+1)

    for m in URL_RE.finditer(text):
        raw = m.group(0).rstrip(".,;:!?，。；！？")
        end = m.start() + len(raw)
        try:
            parsed = urlsplit(raw)
            host = (parsed.hostname or "").lower().rstrip(".")
            scheme = parsed.scheme.lower()
        except ValueError:
            emit("L_INVALID", "link", "medium", "异常 URL 结构",
                 "手工检查链接，不要自动访问。", m.start(), end)
            continue
        def link(id_, severity, title, advice):
            emit(id_, "link", severity, title, advice, m.start(), end)
        if scheme in {"javascript", "data", "file", "ftp"}:
            link("L_SCHEME", "high", "高风险 URI 协议", "不要自动打开、执行或读取；核对用途。")
            continue
        # External URL is only a review signal; it is never fetched.
        link("L_EXTERNAL", "info", "网络链接待审查", "离线工具不验证网站信誉；核对域名、用途与授权。")
        if not host:
            link("L_INVALID", "medium", "URL 缺少有效主机", "检查链接格式。")
        if scheme == "http":
            link("L_HTTP", "low", "明文 HTTP 链接", "若需传输数据，应优先使用受信任的 HTTPS 端点。")
        if parsed.username is not None or parsed.password is not None:
            link("L_USERINFO", "high", "URL 包含 userinfo", "检查 @ 前后的真实主机，避免误导或泄漏凭据。")
        if host in SHORTENERS:
            link("L_SHORTENER", "medium", "短链接服务", "在隔离环境人工核验目标；扫描器不会自动解析跳转。")
        if any(part.startswith("xn--") for part in host.split(".")) or any(ord(ch) > 127 for ch in host):
            link("L_IDN", "medium", "国际化域名需核验", "检查同形字及预期域名；国际化域名并不必然恶意。")
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            link("L_IP", "medium", "直接使用 IP 地址", "核对目标归属与网络访问授权，尤其是内网或回环地址。")
        if "%" in host or "\\" in raw:
            link("L_OBFUSCATED", "high", "URL 含异常转义或反斜杠", "不同解析器可能解释为不同目标；不要自动访问。")

    # Repeated matches never inflate score indefinitely. Cap category contribution.
    category_scores = {}
    for cat, weight in unique.values():
        category_scores[cat] = category_scores.get(cat, 0) + weight
    category_scores = {cat: min(60, weight) for cat, weight in sorted(category_scores.items())}
    score = min(100, sum(category_scores.values()))
    order = lambda ev: (-ev["points"], ev["line"], ev["column"], ev["rule_id"])
    evidence = (sorted(primary.values(), key=order) + sorted(extras, key=order))[:evidence_limit]
    evidence.sort(key=lambda ev: (ev["line"], ev["column"], ev["rule_id"]))
    return dict(score=score, level=risk_level(score), flagged=score >= threshold,
                category_scores=category_scores, matched_rule_ids=sorted(unique), total_findings=total,
                omitted_findings=total-len(evidence), findings=evidence)


def read_file(path, max_bytes):
    # lstat + O_NOFOLLOW where available prevents following a final symlink.
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("不是普通文件")
        if st.st_size > max_bytes:
            raise ValueError(f"文件超出 {max_bytes} 字节限制")
        with os.fdopen(fd, "rb", closefd=False) as f:
            data = f.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise ValueError(f"文件超出 {max_bytes} 字节限制")
    finally:
        os.close(fd)
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        text = data.decode("utf-16")
    else:
        text = data.decode("utf-8-sig")
    if "\x00" in text:
        raise ValueError("内容含 NUL，可能是二进制文件（未扫描）")
    return text, len(data)


def discover(targets, all_files=False, exclude=()):
    files, errors, skipped = {}, [], []
    exclude = {os.path.abspath(x) for x in exclude}
    def error(path, reason):
        errors.append({"path": visible(path), "error": visible(reason)})
    def add(path, explicit=False):
        key = os.path.abspath(path)
        if key in exclude:
            skipped.append({"path": visible(path), "reason": "报告输出路径"})
            return
        try:
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode):
                skipped.append({"path": visible(path), "reason": "符号链接"})
            elif not stat.S_ISREG(mode):
                skipped.append({"path": visible(path), "reason": "非普通文件"})
            elif explicit or all_files or path.suffix.lower() in EXTENSIONS or path.name.lower() in STEMS:
                files[key] = path
            else:
                skipped.append({"path": visible(path), "reason": "扩展名不在扫描范围"})
        except OSError as exc:
            error(path, exc)
    for target in targets:
        p = Path(target)
        try:
            mode = p.lstat().st_mode
        except OSError as exc:
            error(p, exc)
            continue
        if stat.S_ISLNK(mode):
            error(p, "显式输入是符号链接，拒绝跟随")
        elif stat.S_ISDIR(mode):
            def walk_error(exc):
                error(getattr(exc, "filename", p), exc)
            for root, dirs, names in os.walk(p, followlinks=False, onerror=walk_error):
                kept = []
                for d in sorted(dirs):
                    child = Path(root) / d
                    if d in EXCLUDE_DIRS or child.is_symlink():
                        skipped.append({"path": visible(child), "reason": "默认排除目录或符号链接"})
                    else:
                        kept.append(d)
                dirs[:] = kept
                for name in sorted(names):
                    add(Path(root) / name)
        elif stat.S_ISREG(mode):
            add(p, explicit=True)
        else:
            error(p, "显式输入不是普通文件或目录")
    return [files[k] for k in sorted(files)], errors, skipped


def scan(targets, rules, threshold=30, max_bytes=1024*1024, all_files=False,
         evidence_limit=200, redact=False, exclude=()):
    paths, errors, skipped = discover(targets, all_files, exclude)
    files = []
    for path in paths:
        try:
            text, size = read_file(path, max_bytes)
            report = scan_text(text, rules, threshold, evidence_limit, redact)
            report.update(path=visible(path.as_posix()), size_bytes=size)
            files.append(report)
        except (OSError, UnicodeError, ValueError) as exc:
            errors.append({"path": visible(path), "error": visible(exc)})
    if not files and not errors:
        errors.append({"path": "", "error": "未找到符合范围的可扫描文件"})
    return {
        "schema_version": 1, "scanner_version": VERSION,
        "config": {"threshold": threshold, "max_bytes": max_bytes, "all_files": all_files,
                   "evidence_limit": evidence_limit, "redacted": redact,
                   "regex_rule_count": len(rules)},
        "summary": {"scanned": len(files), "flagged": sum(f["flagged"] for f in files),
                    "findings": sum(f["total_findings"] for f in files),
                    "errors": len(errors), "skipped": len(skipped),
                    "max_score": max((f["score"] for f in files), default=0)},
        "files": files, "errors": errors, "skipped": skipped,
    }


def as_html(report):
    esc = lambda x: html.escape(visible(x), quote=True)
    s = report["summary"]
    cards = "".join(f'<div class="stat"><small>{name}</small><strong>{value}</strong></div>'
                    for name, value in [("已扫描", s["scanned"]), ("高于阈值", s["flagged"]),
                                        ("证据命中", s["findings"]), ("扫描错误", s["errors"]),
                                        ("最高评分", s["max_score"])])
    sections = []
    for f in sorted(report["files"], key=lambda x: (-x["score"], x["path"])):
        sev = "danger" if f["flagged"] else "ok"
        rows = []
        for ev in f["findings"]:
            location = f'{ev["line"]}:{ev["column"]}–{ev["end_line"]}:{ev["end_column"]}'
            excerpt = "已隐藏" if ev["excerpt"] is None else esc(ev["excerpt"])
            rows.append(f'<tr><td>{esc(location)}</td><td><b>{esc(ev["rule_id"])}</b><br>{esc(CATEGORIES[ev["category"]])}</td>'
                        f'<td>{esc(ev["severity"])} / {ev["points"]}</td><td>{esc(ev["title"])}<pre>{excerpt}</pre>'
                        f'<small>{esc(ev["advice"])}</small></td></tr>')
        omitted = f'<p class="hint">另有 {f["omitted_findings"]} 条省略（仍计入评分）。</p>' if f["omitted_findings"] else ""
        body = ('<div class="scroll"><table><thead><tr><th>行:列</th><th>规则 / 类别</th><th>级别 / 分值</th>'
                '<th>证据 / 建议</th></tr></thead><tbody>' + "".join(rows) + '</tbody></table></div>') if rows else '<p>未显示证据。</p>'
        cats = " · ".join(f"{CATEGORIES[k]} {v}" for k, v in f["category_scores"].items()) or "无规则命中"
        sections.append(f'<details {"open" if f["flagged"] else ""}><summary><span class="{sev} score">{f["score"]}/100</span>'
                        f'<span class="path">{esc(f["path"])}</span><span class="count">{f["total_findings"]} 条</span></summary>'
                        f'<p class="hint">{esc(cats)} · {f["size_bytes"]} 字节</p>{body}{omitted}</details>')
    issues = "".join(f'<li>{esc(e["path"])}：{esc(e["error"])}</li>' for e in report["errors"])
    skipped = "".join(f'<li>{esc(e["path"])}：{esc(e["reason"])}</li>' for e in report["skipped"])
    return """<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Agent Skill 安全扫描报告</title><style>
:root{color-scheme:light;--ink:#172938;--muted:#526575;--line:#d9e2e7}
*{box-sizing:border-box}body{margin:0;background:#f3f6f8;color:var(--ink);font:15px/1.55 system-ui,sans-serif}
main{max-width:1100px;margin:auto;padding:30px 18px 50px}header{border-bottom:1px solid var(--line);padding-bottom:18px}
h1{font-size:clamp(23px,4vw,34px);margin:0 0 8px}h2{font-size:19px}p{margin:8px 0}small,.hint{color:var(--muted)}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px;margin:20px 0}
.stat,details{background:white;border:1px solid var(--line);border-radius:9px;padding:14px}
.stat strong{display:block;font-size:30px;line-height:1.3;font-variant-numeric:tabular-nums}
details{margin:11px 0}summary{cursor:pointer;overflow-wrap:anywhere;display:flex;align-items:center;gap:12px}
summary:before{content:'▸';color:var(--muted)}details[open]>summary:before{content:'▾'}
.score{font-weight:750;padding:4px 8px;border-radius:5px;white-space:nowrap}
.danger{color:#9b2525;background:#fce8e7}.ok{color:#225c54;background:#e5f2ed}
.path{flex:1;font-weight:600}.count{color:var(--muted);white-space:nowrap}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;min-width:680px}
td,th{padding:10px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}th{background:#eef3f6}
td:nth-child(1),td:nth-child(3){white-space:nowrap}pre{font:13px/1.5 ui-monospace,monospace;white-space:pre-wrap;overflow-wrap:anywhere;background:#edf2f5;padding:8px;border-radius:4px}
li{overflow-wrap:anywhere}footer{color:var(--muted);margin-top:25px}
</style></head><body><main><header><h1>Agent Skill 安全扫描报告</h1>""" + (
        f'<p>扫描引擎 {VERSION} · 风险阈值 {report["config"]["threshold"]}/100 · '
        f'规则匹配属于启发式证据，不能证明文件安全或恶意。</p></header><div class="stats">{cards}</div>'
        f'<h2>文件与证据</h2>{"".join(sections) or "<p>没有已扫描文件。</p>"}'
        f'<h2>扫描错误（{len(report["errors"])}）</h2><ul>{issues or "<li>无</li>"}</ul>'
        f'<details><summary>跳过项（{len(report["skipped"])}）</summary><ul>{skipped or "<li>无</li>"}</ul></details>'
        '<footer>本报告可能含敏感提示词片段，请限制访问。离线生成；无脚本、无远程资源、无可点击样本链接。</footer>'
        '</main></body></html>\n')


def write_atomic(path, content):
    path = Path(path)
    # Do not create unexpected directory trees or follow report symlinks.
    if path.is_symlink():
        raise ValueError("拒绝写入符号链接报告路径")
    fd, tmp = tempfile.mkstemp(prefix=".skillscan-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(content)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def bounded_int(lo, hi):
    def parse(value):
        n = int(value)
        if not lo <= n <= hi:
            raise argparse.ArgumentTypeError(f"需要 {lo}–{hi} 之间的整数")
        return n
    return parse


def main(argv=None):
    parser = argparse.ArgumentParser(description="Agent Skill 安全扫描器：离线静态检查，不执行输入或访问链接。")
    parser.add_argument("targets", nargs="+", help="一个或多个文件/目录")
    parser.add_argument("--rules", action="append", default=[], metavar="JSON", help="额外的可信 JSON 规则库（可重复）")
    parser.add_argument("--no-default-rules", action="store_true", help="仅使用自定义正则规则（仍启用 Unicode/URL 检查）")
    parser.add_argument("--threshold", type=bounded_int(1, 100), default=30, help="风险判定阈值（默认 30）")
    parser.add_argument("--max-bytes", type=bounded_int(1, 16*1024*1024), default=1024*1024, help="单文件大小上限（默认 1 MiB）")
    parser.add_argument("--max-evidence", type=bounded_int(1, 10000), default=200, help="每文件最大证据展示数（默认 200）")
    parser.add_argument("--all-files", action="store_true", help="目录内尝试读取所有普通文件")
    parser.add_argument("--redact", action="store_true", help="隐藏报告中的原始证据片段")
    parser.add_argument("--json", metavar="PATH", help="生成 JSON 报告")
    parser.add_argument("--html", metavar="PATH", help="生成独立 HTML 报告")
    parser.add_argument("--quiet", action="store_true", help="仅通过退出码及报告呈现结果")
    parser.add_argument("--version", action="version", version=VERSION)
    args = parser.parse_args(argv)
    try:
        outputs = [p for p in [args.json, args.html] if p]
        if len({os.path.abspath(p) for p in outputs}) != len(outputs):
            raise ValueError("JSON 和 HTML 报告路径必须不同")
        paths = ([] if args.no_default_rules else [DEFAULT_RULES]) + args.rules
        protected = [Path(p).resolve() for p in args.targets if Path(p).is_file()] + [Path(p).resolve() for p in paths]
        if any(Path(p).resolve() in protected for p in outputs):
            raise ValueError("报告路径不能覆盖显式扫描输入或规则文件")
        # Existing reports need a distinct path; never overwrite a scanned artifact.
        for p in outputs:
            if Path(p).exists():
                raise ValueError(f"报告文件已存在，请选择新路径或明确手工删除：{p}")
        rules = load_rules(paths)
        report = scan(args.targets, rules, args.threshold, args.max_bytes, args.all_files,
                      args.max_evidence, args.redact, outputs)
        if args.json:
            write_atomic(args.json, json.dumps(report, ensure_ascii=False, indent=2) + "\n")
        if args.html:
            write_atomic(args.html, as_html(report))
    except (OSError, ValueError, re.error, UnicodeError) as exc:
        print("错误：" + visible(exc), file=sys.stderr)
        return 2
    if not args.quiet:
        s = report["summary"]
        print(f'扫描 {s["scanned"]} 个文件 | 告警 {s["flagged"]} | 证据 {s["findings"]} | 错误 {s["errors"]} | 跳过 {s["skipped"]}')
        for item in report["files"]:
            print(f'[{item["score"]:3}/100 {item["level"]}] {item["path"]}')
            for ev in item["findings"]:
                print(f'  {ev["line"]}:{ev["column"]} {ev["rule_id"]} ({ev["severity"]}) {visible(ev["title"])}')
                if ev["excerpt"] is not None:
                    print("    " + ev["excerpt"])
            if item["omitted_findings"]:
                print(f'  ... 省略 {item["omitted_findings"]} 条证据')
        for issue in report["errors"]:
            print(f'未扫描：{issue["path"]} {issue["error"]}', file=sys.stderr)
    return 2 if report["errors"] else 1 if report["summary"]["flagged"] else 0


if __name__ == "__main__":
    sys.exit(main())
