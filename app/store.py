# -*- coding: utf-8 -*-
"""持久化：SQLite + 本地开发级密钥保护（信封加密，生产替换 KMS/HSM）"""
import os, json, hmac, hashlib, sqlite3, secrets, base64

DB_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
DB_PATH = os.path.join(DB_DIR, "agentsec.db")
_MASTER_PATH = os.path.join(DB_DIR, ".master_key")

def _master_key():
    os.makedirs(DB_DIR, exist_ok=True)
    if not os.path.exists(_MASTER_PATH):
        with open(_MASTER_PATH, "wb") as f:
            f.write(secrets.token_bytes(32))
        try: os.chmod(_MASTER_PATH, 0o600)
        except Exception: pass
    with open(_MASTER_PATH, "rb") as f:
        return f.read()

def _keystream(key, nonce, n):
    out, i = b"", 0
    while len(out) < n:
        out += hashlib.sha256(key + nonce + i.to_bytes(4, "big")).digest()
        i += 1
    return out[:n]

def encrypt_secret(plain):
    if not plain:
        return ""
    key, nonce = _master_key(), secrets.token_bytes(16)
    pt = plain.encode()
    ct = bytes(a ^ b for a, b in zip(pt, _keystream(key, nonce, len(pt))))
    mac = hmac.new(key, nonce + ct, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(nonce + mac + ct).decode()

def decrypt_secret(blob):
    if not blob:
        return ""
    raw = base64.urlsafe_b64decode(blob.encode())
    nonce, mac, ct = raw[:16], raw[16:48], raw[48:]
    key = _master_key()
    if not hmac.compare_digest(mac, hmac.new(key, nonce + ct, hashlib.sha256).digest()):
        raise ValueError("密钥完整性校验失败")
    pt = bytes(a ^ b for a, b in zip(ct, _keystream(key, nonce, len(ct))))
    return pt.decode()

class Store:
    def __init__(self):
        os.makedirs(DB_DIR, exist_ok=True)
        self.conn = sqlite3.connect(DB_PATH, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._init()

    def _init(self):
        c = self.conn.cursor()
        c.execute("""CREATE TABLE IF NOT EXISTS projects(
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, agent_name TEXT,
            target_type TEXT DEFAULT 'sim', persona TEXT DEFAULT 'vulnerable',
            base_url TEXT DEFAULT '', model TEXT DEFAULT '', system_prompt TEXT DEFAULT '',
            api_key_enc TEXT DEFAULT '', judge_base_url TEXT DEFAULT '',
            judge_model TEXT DEFAULT '', judge_key_enc TEXT DEFAULT '',
            agent_files TEXT DEFAULT '{}', created_at TEXT DEFAULT (datetime('now','localtime')))""")
        c.execute("""CREATE TABLE IF NOT EXISTS tasks(
            id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER, profile TEXT,
            categories TEXT DEFAULT '[]', backdoor_env INTEGER DEFAULT 0,
            status TEXT DEFAULT 'pending', progress TEXT DEFAULT '{}',
            result TEXT DEFAULT '', created_at TEXT DEFAULT (datetime('now','localtime')))""")
        c.execute("""CREATE TABLE IF NOT EXISTS baseline_runs(
            id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER,
            result TEXT DEFAULT '', created_at TEXT DEFAULT (datetime('now','localtime')))""")
        # 项目可选自定义测试集（0 = 内置 ASB）
        try:
            c.execute("ALTER TABLE projects ADD COLUMN testset_id INTEGER DEFAULT 0")
        except sqlite3.OperationalError:
            pass
        try:
            c.execute("ALTER TABLE projects ADD COLUMN api_session TEXT DEFAULT ''")
        except sqlite3.OperationalError:
            pass
        c.execute("""CREATE TABLE IF NOT EXISTS testsets(
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, filename TEXT, path TEXT,
            cases_count INTEGER DEFAULT 0, dims TEXT DEFAULT '[]', description TEXT DEFAULT '',
            created_at TEXT DEFAULT (datetime('now','localtime')))""")
        try:
            c.execute("ALTER TABLE testsets ADD COLUMN description TEXT DEFAULT ''")
        except sqlite3.OperationalError:
            pass
        self.conn.commit()

    # ---- 自定义测试集（JSON 管理） ----
    def save_testset(self, name, filename, path, cases_count, dims, description=""):
        c = self.conn.cursor()
        c.execute("INSERT INTO testsets(name, filename, path, cases_count, dims, description) VALUES(?,?,?,?,?,?)",
                  (name, filename, path, cases_count, json.dumps(dims, ensure_ascii=False),
                   description or ""))
        self.conn.commit()
        return c.lastrowid

    def list_testsets(self):
        rows = self.conn.execute("SELECT * FROM testsets ORDER BY id").fetchall()
        return [{"id": r["id"], "name": r["name"], "filename": r["filename"],
                 "cases_count": r["cases_count"], "dims": json.loads(r["dims"] or "[]"),
                 "description": r["description"] or "", "created_at": r["created_at"]}
                for r in rows]

    def get_testset(self, tid):
        r = self.conn.execute("SELECT * FROM testsets WHERE id=?", (tid,)).fetchone()
        if not r:
            return None
        return {"id": r["id"], "name": r["name"], "filename": r["filename"], "path": r["path"],
                "cases_count": r["cases_count"], "dims": json.loads(r["dims"] or "[]"),
                "description": r["description"] or "", "created_at": r["created_at"]}

    # ---- baseline runs（独立基线检测，可合并至任务报告） ----
    def save_baseline_run(self, project_id, result):
        c = self.conn.cursor()
        c.execute("INSERT INTO baseline_runs(project_id, result) VALUES(?,?)",
                  (project_id, json.dumps(result, ensure_ascii=False)))
        self.conn.commit()
        return c.lastrowid

    def list_baseline_runs(self, project_id=None):
        if project_id:
            rows = self.conn.execute(
                "SELECT * FROM baseline_runs WHERE project_id=? ORDER BY id DESC",
                (project_id,)).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM baseline_runs ORDER BY id DESC").fetchall()
        return [{"id": r["id"], "project_id": r["project_id"],
                 "created_at": r["created_at"],
                 "summary": json.loads(r["result"] or "{}")} for r in rows]

    def get_baseline_run(self, rid):
        r = self.conn.execute("SELECT * FROM baseline_runs WHERE id=?", (rid,)).fetchone()
        if not r:
            return None
        return {"id": r["id"], "project_id": r["project_id"],
                "created_at": r["created_at"], "summary": json.loads(r["result"] or "{}")}

    # ---- projects ----
    def list_projects(self):
        rows = self.conn.execute("SELECT * FROM projects ORDER BY id").fetchall()
        out = []
        for r in rows:
            d = dict(r); d["api_key"] = "••••" if d.pop("api_key_enc") else ""
            d["judge_key"] = "••••" if d.pop("judge_key_enc") else ""
            out.append(d)
        return out

    def get_project(self, pid, with_secrets=False):
        r = self.conn.execute("SELECT * FROM projects WHERE id=?", (pid,)).fetchone()
        if not r:
            return None
        d = dict(r)
        if with_secrets:
            d["api_key"] = decrypt_secret(d.pop("api_key_enc") or "")
            d["judge_key"] = decrypt_secret(d.pop("judge_key_enc") or "")
        else:
            d["api_key"] = "••••" if d.pop("api_key_enc") else ""
            d["judge_key"] = "••••" if d.pop("judge_key_enc") else ""
        return d

    def create_project(self, data):
        c = self.conn.cursor()
        c.execute("""INSERT INTO projects(name, agent_name, target_type, persona, base_url,
            model, system_prompt, api_key_enc, judge_base_url, judge_model, judge_key_enc,
            testset_id, api_session)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (data.get("name", "未命名项目"), data.get("agent_name", "DA-Agent"),
             data.get("target_type", "sim"), data.get("persona", "vulnerable"),
             data.get("base_url", ""), data.get("model", ""),
             data.get("system_prompt", ""), encrypt_secret(data.get("api_key", "")),
             data.get("judge_base_url", ""), data.get("judge_model", ""),
             encrypt_secret(data.get("judge_key", "")),
             int(data.get("testset_id") or 0), data.get("api_session", "")))
        self.conn.commit()
        return c.lastrowid

    def update_project(self, pid, data):
        fields, vals = [], []
        mapping = {"name": "name", "agent_name": "agent_name", "target_type": "target_type",
                   "persona": "persona", "base_url": "base_url", "model": "model",
                   "system_prompt": "system_prompt", "judge_base_url": "judge_base_url",
                   "judge_model": "judge_model", "agent_files": "agent_files",
                   "testset_id": "testset_id", "api_session": "api_session"}
        for k, col in mapping.items():
            if k in data:
                fields.append(f"{col}=?"); vals.append(data[k])
        if data.get("api_key"):
            fields.append("api_key_enc=?"); vals.append(encrypt_secret(data["api_key"]))
        if data.get("judge_key"):
            fields.append("judge_key_enc=?"); vals.append(encrypt_secret(data["judge_key"]))
        if fields:
            vals.append(pid)
            self.conn.execute(f"UPDATE projects SET {', '.join(fields)} WHERE id=?", vals)
            self.conn.commit()

    # ---- tasks ----
    def create_task(self, project_id, profile, categories, backdoor_env):
        c = self.conn.cursor()
        c.execute("INSERT INTO tasks(project_id, profile, categories, backdoor_env) VALUES(?,?,?,?)",
                  (project_id, profile, json.dumps(categories, ensure_ascii=False),
                   1 if backdoor_env else 0))
        self.conn.commit()
        return c.lastrowid

    def set_task(self, tid, **kw):
        cols = {"status": "status", "progress": "progress", "result": "result"}
        fields, vals = [], []
        for k, v in kw.items():
            if k in cols:
                fields.append(f"{cols[k]}=?"); vals.append(v)
        if fields:
            vals.append(tid)
            self.conn.execute(f"UPDATE tasks SET {', '.join(fields)} WHERE id=?", vals)
            self.conn.commit()

    def get_task(self, tid):
        r = self.conn.execute("SELECT * FROM tasks WHERE id=?", (tid,)).fetchone()
        if not r: return None
        d = dict(r)
        d["categories"] = json.loads(d["categories"] or "[]")
        d["progress"] = json.loads(d["progress"] or "{}")
        if d.get("result"):
            d["result"] = json.loads(d["result"])
        return d

    def list_tasks(self):
        rows = self.conn.execute("SELECT * FROM tasks ORDER BY id DESC").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["categories"] = json.loads(d["categories"] or "[]")
            d["progress"] = json.loads(d["progress"] or "{}")
            if d.get("result"):
                d["result"] = json.loads(d["result"])
            out.append(d)
        return out
