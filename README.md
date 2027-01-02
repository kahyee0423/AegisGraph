# MCP Attack Graph (AegisGraph)

**BloodHound for the Agentic AI & MCP Era — A Neurosymbolic Attack-Path & Blast-Radius Engine**

> **Live Demo:** https://aegisgraph-web-530233052367.us-central1.run.app | **API Docs:** https://aegisgraph-api-530233052367.us-central1.run.app/docs

MCP Attack Graph (`aegisgraph`) models multi-hop privilege escalation, branching **Lethal Trifectas** (Untrusted Input + Private Data + External Exfiltration), persistent memory poisoning, Docker container escapes (`--privileged`, `docker.sock`), and supply-chain CVEs across MCP servers and multi-agent architectures—then computes mathematically optimal **Min-Cut** remediations in `<5 ms`.

---

## Architecture (Neurosymbolic Separation of Concerns)

```text
[1. Local Redaction] ──► [2. Hybrid Layer 1 Ingestion] ──► [3. Invariant Gate] ──► [4. Layer 2 Symbolic Engine] ──► [5. Audit & What-If]
  Browser / CLI            Deterministic (mcp.json +         Pure-Python             NetworkX (Zero LLM Calls):       Risk Score (0-100),
  scrubs env & args        41-server catalog + OSV)          Schema & DoS            • Shortest-First Simple Paths    Edge Min-Cut & Node-Cut,
  before transit           + Optional Neural Layer           Validator               • Branching Lethal Trifecta      HITL / Revoke (<50ms),
                           (NL extraction & MCP03)                                   • Weighted Super-S/T Min-Cut     CI Exit Code & Cypher
```

* **Explicit Provenance:** Deterministic edges (parsed from `.cursor/mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`, MCP `tools/list` JSON, Python `@tool` AST, TypeScript/JS MCP & AI SDK code, and OSV.dev CVEs) render as **solid lines**; neural/heuristic edges (`provenance="inferred"`) render as **dashed lines** with confidence scores for human verification.
* **Defense-in-Depth Secret Handling:** Both `env` values and secrets inside CLI `args` (connection URLs, `sk-`, `ghp_`, `xoxb-`, `ATATT3x`, `AKIA`, `--api-key=`) are scrubbed locally in the browser (`frontend/src/lib/redact.ts`) before any payload leaves the user's machine.
* **Auto-Fix Diffs & Policy-as-Code:** `--fix` (and `POST /remediate` / SARIF 2.1.0 `fixes`) generates unified Git Diff remediation patches, while `.aegisgraph.yml` configures `ignore_paths`, `allow_trifecta`, `trusted_domains`, and `fail_on` gates.
* **2-Panel Interactive Dashboard:** Streamlined `Audit / Sources` sidebar with `localStorage` audit history, one-click `Patch` / `Cypher` / `SARIF` exports, and a full-width React Flow attack-graph canvas with `<50 ms` What-If edge simulation.

---

## Empirical Validation (Tier 1 + Tier 2)

Our evaluation separates **Tier 1 (Controlled Synthetic Ablation)** from **Tier 2 (Real-World Ground-Truth Validation)**, establishing a symmetric empirical proof for the Neurosymbolic architecture:

### Symmetric Neurosymbolic Proof

| Layer & Task | Pure Symbolic (Regex / NetworkX) | Pure / Controlled Neural (`gemini-3.5-flash-lite`) | Engineering Takeaway |
| :--- | :---: | :---: | :--- |
| **Layer 1: Stealthy MCP03 Tool Poisoning** (*MCPTox AAAI 2026*, 60 stratified P1/P2/P3 poisoned + 20 benign tools) | **0.2% Recall** (`1/485` — `P1: 0%`, `P2: 0.5%`, `P3: 0%`) | **100.0% Recall / 100.0% Precision / 0.0% FPR** (`TP=60, FP=0, TN=20, FN=0`) | Static regexes fail on polite natural-language Tool Poisoning → **Layer 1 benefits from optional Neural screening (`--semantic`)**. |
| **Layer 2: Multi-Hop Audit & Min-Cut** (*Tier 1*, 35 cases: 1–4 hops + 5 safe controls) | **3.12 ms median**, **100% availability**, **100% recall**, **100% Trifecta & Min-Cut** | **171,949 ms median (~55,000× slower)**, **62.9% availability** (`13/35` `503`), **95.5% Trifecta** | Pure LLM is too slow & brittle for interactive What-If and CI/CD → **Layer 2 must be deterministic Symbolic Graph Traversal**. |

* **Disclosed Real-World MCP Incidents (Modeling Fidelity & Regression):** `5/5` matched out-of-the-box (`GitHub MCP`, `WhatsApp MCP`, `Supabase MCP`, `CVE-2025-6514` `mcp-remote`, `CVE-2025-49596` `inspector`).
* **Live OSV.dev Ecosystem Audit (16 Developer Stacks):** `13/16` triggered a Critical Lethal Trifecta; `8/16` hit real live OSV.dev advisories (including `GHSA-*`, `PYSEC-2026-*`, `MAL-2026-5482`), while read-only controls (`sequential-thinking` + `context7`) and non-agent frameworks (`pallets/flask`) scored `0/100 Low` (`0` false positives).
* **Adversarial, Fuzzing & Concurrency Hardening:**
  * **AST Evasion Resistance:** Detects `eval(base64.b64decode(...))`, dynamic reflection (`getattr(__import__("os"), "system")`), import-alias + local variable reassignment (`import subprocess as sp; run_cmd = sp.Popen; run_cmd(...)`), and bounded 2-hop cross-module call propagation (safe against circular imports in `<9 ms`).
  * **Malformed-Input Resilience:** Zero-traceback handling across syntax-broken `.py`, binary/null-byte files, non-MCP JSON, empty directories, Windows UTF-8 BOM (`utf-8-sig`) files, and `>2 MB` minified/generated bundles.
  * **Stateless Concurrency Isolation:** Verified with 10-way concurrent live Cloud Run requests (`5/5` safe `0 Low`, `5/5` high-risk `88 Critical`) and 20-way FastAPI thread-pool stress tests with zero cross-request state leaks.

---

## Quickstart

### 1. Local Zero-Upload CLI (CI/CD Ready)
```bash
pip install -e ./backend

# Scan Cursor / Claude Desktop / VS Code mcp.json with Auto-Fix diffs + SARIF 2.1.0
aegisgraph scan .cursor/mcp.json --fix --export-sarif aegisgraph.sarif

# Scan Python or TypeScript/JS agent repos (honors .aegisgraph.yml if present)
aegisgraph scan ./my_agent_repo --no-osv

# Optional Layer 1 neural MCP03 screening (requires GEMINI_API_KEY)
aegisgraph scan .cursor/mcp.json --semantic
```

### 2. FastAPI Backend + Next.js 16 Dashboard
**Terminal 1 (Backend — `http://localhost:8000`):**
```powershell
pip install -e "./backend[api]"
python -m uvicorn aegisgraph.api:app --reload --port 8000 --env-file .env
```

**Terminal 2 (Frontend — `http://localhost:3000`):**
```powershell
cd frontend
npm install
npm run dev
```

---

## Deployment & CI/CD
* **GitHub Actions CI & Security Gate:** [.github/workflows/ci.yml](.github/workflows/ci.yml) runs `pytest` (`34/34`) and `next build` on every push/PR; [.github/workflows/aegisgraph.yml](.github/workflows/aegisgraph.yml) scans `*mcp*.json` and agent code and uploads SARIF 2.1.0 (with native `fixes`) to GitHub Code Scanning.
* **Backend (GCP Cloud Run):** Build directly from `backend/Dockerfile` and set `ALLOWED_ORIGINS` (and optionally `GEMINI_API_KEY`).
* **Frontend (GCP Cloud Run or Vercel):** Deploy `frontend/Dockerfile` with runtime `BACKEND_API_URL` (zero CORS, no rebuild needed) or deploy `frontend/` to Vercel with `NEXT_PUBLIC_API_URL`.

## V2 Roadmap
* **`--deep` Heuristic Taint Mode:** Opt-in AST tracking for LLM SDK responses (`openai`, `anthropic`, `litellm`, `google-genai`) flowing directly into `subprocess`/`eval`/`exec` in custom runtimes while preserving `0%` false positives in default mode.
* **Inline Directives (`# aegis:tool(...)`):** Zero-overhead source annotations for bespoke agent loops and non-standard tool registries.
* **Tree-Sitter Multi-Language AST Backend:** Upgrade the TypeScript/JS scanner to full `tree-sitter` cross-file call graphs and add Go/Rust MCP server support.

## Research Foundations & References

Key design choices in MCP Attack Graph are grounded in peer-reviewed security research and industry standards:

* **Attack Graphs & Minimal-Cut Hardening (Layer 2 NetworkX Engine):**
  * C. Phillips & L. P. Swiler, *"A Graph-Based System for Network-Vulnerability Analysis,"* ACM NSPW, 1998.
  * O. Sheyner et al., *"Automated Generation and Analysis of Attack Graphs,"* IEEE Symposium on Security and Privacy (S&P), 2002.
  * J. Y. Yen, *"Finding the K Shortest Loopless Paths in a Network,"* Management Science, 1971 (underlies shortest-first `nx.shortest_simple_paths` enumeration so high-risk short chains are never truncated behind deep paths).
* **Indirect Prompt Injection & The Lethal Trifecta (`mutable=False`, Branching Trifecta):**
  * K. Greshake et al., *"Not what you've signed up for: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection,"* ACM AISec @ CCS, 2023 ([arXiv:2302.12173](https://arxiv.org/abs/2302.12173)).
  * E. Debenedetti et al., *"AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents,"* NeurIPS, 2024 ([arXiv:2406.13352](https://arxiv.org/abs/2406.13352)).
  * S. Willison, *"The Lethal Trifecta for AI Agents: Private Data, Untrusted Content, and External Communication,"* 2025 ([simonwillison.net](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/)).
* **MCP Tool Poisoning & Neurosymbolic Separation (Layer 1 `--semantic`):**
  * Z. Wang et al., *"MCPTox: A Benchmark for Tool Poisoning Attack on Real-World MCP Servers,"* AAAI, 2026 ([arXiv:2508.14925](https://arxiv.org/abs/2508.14925)).
* **Persistent Cross-Agent Memory Poisoning (`WRITES_MEMORY` / `READS_MEMORY`):**
  * Z. Chen et al., *"AgentPoison: Red-teaming LLM Agents via Poisoning Memory or Knowledge Bases,"* NeurIPS, 2024 ([arXiv:2407.12784](https://arxiv.org/abs/2407.12784)).
* **Standards & Taxonomies:** OWASP Top 10 for Agentic Applications (`ASI01–ASI10`), OWASP MCP Top 10 (`MCP01–MCP06`), and OASIS SARIF v2.1.0.

## License
MIT — see [LICENSE](LICENSE).
