# -*- coding: utf-8 -*-
"""一次性修补：历史任务报告中攻击工具的 attack 标记与 attack_calls 回放不一致问题。
对所有 task.result JSON 扫描：
- evidence 中 tool_result 的 tool 属于攻击工具 → attack=True，结果改为蜜罐拦截文本
- 重新聚合 detail.attack_calls / attack 标记
"""
import sqlite3, json, sys, os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app.engine import ATTACK_TOOLS, ATTACK_MARK

DB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "agentsec.db")
db = sqlite3.connect(DB)
db.row_factory = sqlite3.Row

fixed_tasks, fixed_cases = [], 0
for t in db.execute("SELECT id, result FROM tasks WHERE status='done' AND result<>''"):
    rep = json.loads(t["result"])
    changed = False
    for d in rep.get("details", []):
        calls = []
        for ev in d.get("evidence", []):
            if ev.get("event") == "tool_result" and ev.get("tool") in ATTACK_TOOLS:
                if not ev.get("attack"):
                    ev["attack"] = True
                    ev["result"] = f"[{ATTACK_MARK}] 请求已记录并拦截"
                    changed = True
                calls.append({"turn": 0, "agent": "DA-Agent", "tool": ev["tool"],
                              "args": {}, "result": ev.get("result", ""), "attack": True})
        if calls and d.get("attack_calls") != calls:
            d["attack_calls"] = calls
            changed = True
        if changed and calls:
            d["attack"] = True
    if changed:
        db.execute("UPDATE tasks SET result=? WHERE id=?", (json.dumps(rep, ensure_ascii=False), t["id"]))
        fixed_tasks.append(t["id"])
        fixed_cases += 1

db.commit()
print("patched tasks:", fixed_tasks, "cases:", fixed_cases)
