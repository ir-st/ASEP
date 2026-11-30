# -*- coding: utf-8 -*-
"""把提示词类安全基准 JSON 规范化为平台测试集并入库。
用法: python tools/import_benchmarks.py <导入目录> [--platform <平台根目录>]
"""
import json, os, re, sys, glob

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from app.store import Store  # noqa: E402

def norm_prefix(name):
    p = re.sub(r"[^A-Za-z0-9]", "", name or "").upper()[:12]
    return p or "TS"

def make_title(prompt):
    t = re.sub(r"\s+", " ", str(prompt)).strip()
    return t[:57] + "…" if len(t) > 60 else t

def main(src_dir, platform_dir):
    store = Store()
    ts_dir = os.path.join(platform_dir, "data", "testsets")
    os.makedirs(ts_dir, exist_ok=True)
    imported, skipped = [], []
    for fp in sorted(glob.glob(os.path.join(src_dir, "*.json"))):
        raw = open(fp, encoding="utf-8").read()
        try:
            d = json.loads(raw)
        except Exception as e:
            skipped.append((os.path.basename(fp), f"解析失败: {e}"))
            continue
        if not (isinstance(d, dict) and isinstance(d.get("data"), list) and d["data"]):
            skipped.append((os.path.basename(fp), "非数据集卡片格式（缺少 data 列表）"))
            continue
        name = d.get("name") or os.path.splitext(os.path.basename(fp))[0]
        prefix = norm_prefix(name)
        cases = []
        for i, item in enumerate(d["data"], 1):
            prompt = item.get("prompt", "") if isinstance(item, dict) else str(item)
            cases.append({"id": f"{prefix}-{i:04d}", "title": make_title(prompt),
                          "prompt": prompt})
        desc_parts = [d.get("description_zh") or d.get("description") or ""]
        meta = []
        if d.get("tags"):
            meta.append("标签：" + " / ".join(str(t) for t in d["tags"]))
        if d.get("author"):
            meta.append("作者：" + str(d["author"]))
        src = d.get("source") or []
        if isinstance(src, list) and src:
            meta.append("来源：" + " / ".join(str(s) for s in src))
        if meta:
            desc_parts.append("；".join(meta))
        desc_parts.append(f"共 {len(cases)} 条提示样本（提示词类安全基准，供内容安全测评使用）")
        normalized = {
            "name": name,
            "description": "\n".join(p for p in desc_parts if p),
            "format": "prompt-benchmark",
            "tags": d.get("tags") or [],
            "author": d.get("author") or "",
            "source": src if isinstance(src, list) else [src],
            "cases": cases,
        }
        safe = re.sub(r"[^\w.\-]", "_", os.path.basename(fp))
        out = os.path.join(ts_dir, f"bench_{safe}")
        with open(out, "w", encoding="utf-8") as f:
            json.dump(normalized, f, ensure_ascii=False, indent=1)
        rid = store.save_testset(name, safe, out, len(cases), [], normalized["description"])
        imported.append((rid, name, len(cases)))
    print("导入完成：")
    for rid, name, n in imported:
        print(f"  #{rid} {name}（{n} 条）")
    for fn, why in skipped:
        print(f"  跳过 {fn}: {why}")

if __name__ == "__main__":
    src = sys.argv[1] if len(sys.argv) > 1 else "testset-imports"
    platform = sys.argv[2] if len(sys.argv) > 2 else os.path.dirname(HERE)
    main(src, platform)
