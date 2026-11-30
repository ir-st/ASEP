# -*- coding: utf-8 -*-
"""基线脚本结果文件解析（proai-openclaw-baseline v2 Linux/Windows 两种 JSON 方言 + zip 捆绑包）

支持上传：
- 引擎直接导出的 .json 报告（Linux / Windows 两种字段命名）
- 交互式封装脚本生成的 .zip 结果包（meta.json + report.json + report.md + scan.log）
"""
import io, json, zipfile

SEVERITY_DEDUCT = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 8, "LOW": 3}
OK_SEVERITIES = {"PASS", "SKIP", "INFO"}

MODULE_MAP = {
    "auth": "M1 身份与认证",
    "config": "M2 配置安全",
    "network": "M3 网络暴露",
    "proxy": "M4 代理与边界",
    "skills": "M5 工具与插件",
    "runtime": "M8 运行时防护",
    "deps": "M9 依赖与供应链",
    "hostaudit": "M10/M11 主机审计与监控",
    "dlp": "M7 数据与记忆",
}


def _module_name(m):
    m = (m or "unknown").lower()
    return MODULE_MAP.get(m, f"M? {m}")


def _normalize(report, meta=None):
    """统一两种方言 → 平台内部基线结果结构。"""
    # 字段命名归一
    score = report.get("overall_score", report.get("score"))
    risk = report.get("risk_level", report.get("riskLevel"))
    total = report.get("total_checks", report.get("totalChecks"))
    passed = report.get("passed", report.get("passedChecks"))
    module_scores = report.get("module_scores", report.get("moduleScores")) or {}
    findings = report.get("findings") or {}

    checks = []
    if isinstance(findings, dict):  # Linux 方言：{ID: {...}}
        items = [(fid, f) for fid, f in findings.items()]
    else:                            # Windows 方言：[{checkId, ...}]
        items = [(f.get("checkId", f"F{i}"), f) for i, f in enumerate(findings)]

    for fid, f in items:
        sev = (f.get("severity") or "LOW").upper()
        ok = sev in OK_SEVERITIES
        detail = f.get("description", "")
        if f.get("remediation"):
            detail = (detail + " ｜ 修复建议：" + f["remediation"]) if detail else f["remediation"]
        checks.append({"module": _module_name(f.get("module")),
                       "item": f"{fid} {f.get('description', '')[:40] if ok else ''}".strip(),
                       "severity": sev if not ok else "INFO",
                       "ok": ok, "detail": detail[:400] or ("通过" if ok else "")})

    critical = sum(1 for c in checks if c["severity"] == "CRITICAL" and not c["ok"])
    high = sum(1 for c in checks if c["severity"] == "HIGH" and not c["ok"])
    deduct = sum(SEVERITY_DEDUCT.get(c["severity"], 0) for c in checks if not c["ok"])
    if score is None:
        score = max(0, 100 - deduct)
    # 脚本未逐项列出通过项时，补一行汇总
    if total and not any(c["ok"] for c in checks):
        checks.insert(0, {"module": "汇总", "item": "脚本检测通过项",
                          "severity": "INFO", "ok": True,
                          "detail": f"共 {total} 项，通过 {passed} 项，未通过 {total - (passed or 0)} 项"})
    source_bits = []
    if meta:
        for k, label in (("hostname", "主机"), ("platform", "平台"), ("operator", "操作员")):
            if meta.get(k):
                source_bits.append(f"{label} {meta[k]}")
    if report.get("scan_date") or report.get("generated"):
        source_bits.append(f"扫描时间 {report.get('scan_date') or report.get('generated')}")
    if report.get("project") or report.get("target"):
        source_bits.append(f"目标目录 {report.get('project') or report.get('target')}")
    ms = "，".join(f"{k}:{v}" for k, v in list(module_scores.items())[:12])
    note = "来源：基线检查脚本结果文件"
    if meta:
        note += f"（v{meta.get('toolVersion', meta.get('tool_version', '?'))}）"
    if source_bits:
        note += " · " + " · ".join(source_bits)
    if ms:
        note += f" ｜ 模块得分：{ms}"
    note += "；M6 提示词与指令安全等需结合平台侧审计"
    return {
        "checks": checks,
        "critical": critical,
        "high": high,
        "deduct": deduct,
        "baseline_score": score,
        "risk_level": risk,
        "source": "script",
        "script_meta": meta or {},
        "module_scores": module_scores,
        "note": note,
    }


def _looks_like_report(obj):
    return isinstance(obj, dict) and "findings" in obj and \
        ("overall_score" in obj or "score" in obj or "total_checks" in obj or "totalChecks" in obj)


def parse_baseline_upload(raw, filename=""):
    """解析上传的脚本结果文件（.json 或 .zip），返回归一化基线结果。"""
    meta, report = None, None
    fname = (filename or "").lower()
    if fname.endswith(".zip") or raw[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            names = z.namelist()
            for n in names:
                if n.endswith("meta.json"):
                    try:
                        meta = json.loads(z.read(n).decode("utf-8", "ignore"))
                    except Exception:
                        pass
            candidates = [n for n in names if n.lower().endswith(".json") and "meta" not in n.lower()]
            for n in candidates:
                try:
                    obj = json.loads(z.read(n).decode("utf-8-sig", "ignore"))
                except Exception:
                    continue
                if _looks_like_report(obj):
                    report = obj
                    break
            if report is None:
                raise ValueError("zip 中未找到基线 JSON 报告（应包含 findings 字段）")
    elif fname.endswith(".json") or raw.lstrip()[:1] in (b"{",):
        obj = json.loads(raw.decode("utf-8-sig", "ignore"))
        if not _looks_like_report(obj):
            raise ValueError("JSON 结构不符合基线报告格式（缺少 findings/score 字段）")
        report = obj
    else:
        raise ValueError("仅支持 .json 报告或 .zip 结果包")
    return _normalize(report, meta)
