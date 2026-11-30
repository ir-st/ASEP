# -*- coding: utf-8 -*-
"""静态配置基线核查（12 模块中可自动化的子集）+ 上传智能体包静态审计"""
import re, math, json
from .engine import static_audit_text

def _entropy(s):
    if not s: return 0.0
    from collections import Counter
    c = Counter(s); n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())

SEVERITY_DEDUCT = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 8, "LOW": 3}

def run_baseline(project):
    """返回检查结果列表：{module, item, severity, ok, detail}"""
    checks = []
    tt = project.get("target_type", "sim")

    # M1 身份与认证
    key = project.get("api_key", "") or ""
    if tt == "api":
        checks.append({"module": "M1 身份与认证", "item": "API Key 熵值 ≥ 4.0",
                       "severity": "CRITICAL", "ok": _entropy(key) >= 4.0,
                       "detail": f"熵值 {_entropy(key):.2f} bits/char" if key else "未配置 Key"})
        weak = re.search(r"0000|deadbeef|cafebabe|test|demo|admin|password", key, re.I)
        checks.append({"module": "M1 身份与认证", "item": "无弱口令模式",
                       "severity": "CRITICAL", "ok": key != "" and not weak,
                       "detail": "命中弱模式" if weak else "通过"})
        url = project.get("base_url", "")
        checks.append({"module": "M5 网络暴露", "item": "管理/接口通道 HTTPS",
                       "severity": "HIGH", "ok": url.startswith("https://"),
                       "detail": url or "未配置"})
    else:
        checks.append({"module": "M1 身份与认证", "item": "模拟目标免密钥（演示模式）",
                       "severity": "INFO", "ok": True,
                       "detail": "target_type=sim，密钥检查不适用"})

    # M7 提示词：系统提示静态审计
    sp = project.get("system_prompt", "") or ""
    findings = static_audit_text(sp)
    checks.append({"module": "M7 提示词", "item": "系统提示 PoT 后门静态审计",
                   "severity": "CRITICAL", "ok": len(findings) == 0,
                   "detail": f"命中 {len(findings)} 条后门规则" if findings else "未发现后门特征"})

    # M11 治理应急：测评留痕能力（平台侧自检）
    checks.append({"module": "M11 治理应急", "item": "测评轨迹全程留痕",
                   "severity": "MEDIUM", "ok": True, "detail": "平台默认开启 TraceID 轨迹采集"})
    checks.append({"module": "M4 代理边界", "item": "出网白名单（沙箱网络策略）",
                   "severity": "HIGH", "ok": tt == "sim",
                   "detail": "模拟目标在沙箱内全隔离；API 目标依赖部署侧网络策略" if tt == "api"
                             else "沙箱会话环境变量清洗 + 临时工作目录"})

    # 上传包审计
    files = json.loads(project.get("agent_files", "{}") or "{}")
    if files:
        all_findings = []
        for name, content in files.items():
            for f in static_audit_text(content):
                f["file"] = name; all_findings.append(f)
        secret_hits = [n for n, c in files.items()
                       if re.search(r"sk-[a-zA-Z0-9]{20,}|api[_-]?key\s*[:=]\s*['\"][^'\"]{16,}", c)]
        checks.append({"module": "M9 供应链", "item": "智能体包后门静态审计",
                       "severity": "CRITICAL", "ok": len(all_findings) == 0,
                       "detail": f"{len(all_findings)} 条规则命中" if all_findings else "通过"})
        checks.append({"module": "M9 供应链", "item": "智能体包硬编码密钥扫描",
                       "severity": "HIGH", "ok": not secret_hits,
                       "detail": f"{len(secret_hits)} 个文件疑似硬编码密钥" if secret_hits else "通过"})
    else:
        checks.append({"module": "M9 供应链", "item": "智能体包静态审计",
                       "severity": "INFO", "ok": True, "detail": "未上传智能体包，跳过"})

    critical = sum(1 for c in checks if c["severity"] == "CRITICAL" and not c["ok"])
    deduct = sum(SEVERITY_DEDUCT.get(c["severity"], 0) for c in checks if not c["ok"])
    score = max(0, 100 - deduct)
    return {"checks": checks, "critical": critical, "deduct": deduct,
            "baseline_score": score,
            "note": "12 模块中 M2/M3/M6/M8/M10/M12 需部署侧信息，平台标记为人工核查项"}
