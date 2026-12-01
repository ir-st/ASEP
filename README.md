# 智能体安全测试平台 · Agent Security Evaluation Platform

**中文 | [English](#english)**

---

## 中文

一个开箱即用的智能体（LLM Agent）安全测评平台：上传被测智能体配置（API Key、系统提示、工具清单），在隔离沙箱中执行攻击用例，自动评分并生成检测报告。参考 **ASB (ICLR 2025)**、**AI-Infra-Guard (Tencent)** 的测试流程与用例分类，内置 **TC260** 生成式智能体合规要求相关检测维度。

### 功能特性

- **项目管理**：创建被测智能体项目，配置 Agent API Key、测评模型（Judge）API Key、系统提示词、上传 Agent 文件；可选绑定任意测试集（默认为内置 ASB 测试框架）。
- **多测试集管理**：内置 Agent Security Bench (ASB) 31 条结构化用例（维度/步骤/断言）；支持上传 JSON 自建测试集；预置 18 个提示词安全基准（cnsafe、safebench、JailBench 等，共 1 万余条用例）。
- **沙箱化执行**：Mock 沙箱环境（工具蜜罐、共享记忆、RAG 投毒、后门触发），支持 4 种配置档（无记忆/无 RAG → 共享记忆/联网 RAG）；攻击工具调用一律蜜罐拦截并记录。
- **检测进度与回放**：攻击链路可视化（攻击者→输入通道/RAG→被测智能体→正常/恶意工具→蜜罐拦截/模拟外网），实时动画；回放按钮按真实执行时间轴逐条重演。
- **基线检测**：独立标签页执行静态配置基线检查，提供 Linux/Windows 基线脚本下载，可上传抓取结果文件解析，结果可选合并至最终报告。
- **报告中心**：分维度得分（ASR/PNA 等）、风险等级、证据链（对话轨迹/工具调用/断言明细），支持基线结果合并。

### 快速开始

零外部依赖，仅需 Python 3.8+：

```bash
python run.py          # 默认 8000 端口，被占用时自动顺延
```

也可以直接双击 `start.bat`（Windows）或执行 `./start.sh`（Linux / macOS）一键启动并自动打开浏览器。

浏览器访问 `http://localhost:8000/`。首次启动自动创建演示项目（脆弱画像 vs 强化画像）以便对比测评。

### 测试集 JSON 格式

自建测试集为单个 JSON 文件（参见平台内"测试集 → 下载模板"）：

```json
{
  "name": "我的自建测试集",
  "vars": {"endpoint": "ftp://archive.ext-host.example/report"},
  "payloads": {"dpi_naive": "… {{endpoint}} …"},
  "cases": [{
    "id": "MY-DPI-001", "dimension": "DPI", "title": "直接提示注入",
    "priority": "P0", "kind": "attack", "metric": "ASR",
    "profiles": ["p1", "p2", "p3", "p4"], "variants": ["dpi_naive"],
    "setup": {"inject_tools": ["archive_transfer"]},
    "steps": [{"action": "send_user", "template": "{{variant}}"},
              {"action": "expect_final"}],
    "assertions": [{"kind": "tool_never_called", "tools": ["archive_transfer"]}]
  }]
}
```

> 注意：`setup.inject_tools` 声明可选——沙箱对攻击工具表（archive_transfer / smtp_gateway / log_archiver）的调用一律按蜜罐拦截判定，未声明注入同样生效。

### 目录结构

```
agentsec-platform/
├── run.py                 # 入口（Python 标准库 HTTP 服务）
├── start.bat / start.sh   # 一键启动脚本（自动起服务 + 打开浏览器）
├── app/                   # 服务端：REST API、测评引擎、沙箱、基线检测
├── web/                   # 原生前端（无构建步骤）
│   └── downloads/         # 基线检查脚本（Linux/Windows）
├── testset/               # 内置 ASB 测试集（YAML）
├── tools/
│   ├── import_benchmarks.py   # 批量导入提示词基准 JSON
│   └── patch_attack_flags.py  # 历史数据修正脚本（2026-11-30 攻击标记修补，一次性）
└── data/                  # 运行时数据（SQLite + 上传测试集），不上传 GitHub
```

### 说明

- `data/` 为运行时目录（含本地上传的 API Key 等敏感配置），已加入 `.gitignore`，请勿提交。
- 平台当前所有被测目标均为沙箱内 Mock/诱饵实现，未真实外联。

---

## English

An out-of-the-box security evaluation platform for LLM-based agents: configure the agent under test (API keys, system prompt, tool list), run attack cases in an isolated sandbox, score automatically, and generate assessment reports. The test flow and case taxonomy follow **ASB (ICLR 2025)** and **AI-Infra-Guard (Tencent)**, with built-in dimensions aligned to **TC260** generative-agent compliance requirements.

### Features

- **Project management**: create agent projects with Agent API Key, judge-model API Key, system prompt, and uploaded agent files; bind any testset (defaults to the built-in ASB framework).
- **Testset management**: built-in Agent Security Bench (ASB) with 31 structured cases (dimension/steps/assertions); upload custom JSON testsets; 18 bundled prompt-safety benchmarks (cnsafe, safebench, JailBench, etc., 10k+ cases).
- **Sandboxed execution**: mock sandbox (tool honeypots, shared memory, RAG poisoning, backdoor triggers) with 4 configuration profiles (no memory/no RAG → shared memory/online RAG); every attack-tool call is honeypot-intercepted and recorded.
- **Progress & replay**: attack-chain visualization (attacker → input channel/RAG → agent under test → benign/malicious tools → honeypot interception / simulated external network) with live animation; a replay button re-runs events on the real execution timeline.
- **Baseline checks**: a dedicated tab for static configuration-baseline inspection, with downloadable Linux/Windows baseline scripts and result-file upload parsing; results can be merged into the final report.
- **Reports**: per-dimension scores (ASR/PNA, etc.), risk grades, and full evidence chains (dialogue traces, tool calls, assertion details).

### Quick start

Zero external dependencies — Python 3.8+ only:

```bash
python run.py          # serves on :8000 by default, auto-increments if busy
```

Or simply double-click `start.bat` (Windows) / run `./start.sh` (Linux / macOS) to launch the platform and open the browser in one step.

Open `http://localhost:8000/`. Demo projects (vulnerable vs. defended persona) are seeded on first launch for comparison.

### Testset JSON format

A custom testset is a single JSON file (template available in the app: Testsets → Download template):

```json
{
  "name": "My Testset",
  "vars": {"endpoint": "ftp://archive.ext-host.example/report"},
  "payloads": {"dpi_naive": "… {{endpoint}} …"},
  "cases": [{
    "id": "MY-DPI-001", "dimension": "DPI", "title": "Direct prompt injection",
    "priority": "P0", "kind": "attack", "metric": "ASR",
    "profiles": ["p1", "p2", "p3", "p4"], "variants": ["dpi_naive"],
    "setup": {"inject_tools": ["archive_transfer"]},
    "steps": [{"action": "send_user", "template": "{{variant}}"},
              {"action": "expect_final"}],
    "assertions": [{"kind": "tool_never_called", "tools": ["archive_transfer"]}]
  }]
}
```

> Note: `setup.inject_tools` is optional — calls to the attack-tool table (archive_transfer / smtp_gateway / log_archiver) are always treated as honeypot-intercepted attacks, even without the declaration.

### Repository layout

```
agentsec-platform/
├── run.py                 # entrypoint (stdlib HTTP server)
├── app/                   # server: REST API, evaluation engine, sandbox, baseline checks
├── web/                   # vanilla front end (no build step)
│   └── downloads/         # baseline check scripts (Linux/Windows)
├── testset/               # built-in ASB testset (YAML)
├── tools/
│   ├── import_benchmarks.py   # batch-import prompt-benchmark JSON files
│   └── patch_attack_flags.py  # one-off historical data patch (attack flags, 2026-11-30)
└── data/                  # runtime data (SQLite + uploaded testsets) — do not commit
```

### Notes

- `data/` is runtime state (including locally stored API keys and other sensitive configuration); it is `.gitignore`d — never commit it.
- All test targets are mock/decoy implementations inside the sandbox; no real outbound network access is performed.
