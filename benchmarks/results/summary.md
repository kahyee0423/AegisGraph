# AegisGraph Benchmark Results

## Benchmark A: End-to-End Multi-Hop Audit (35 Cases: 1–4 Hops + 5 Safe Controls)

| Metric | AegisGraph (NetworkX) | Pure LLM (Strong CoT) |
| :--- | ---: | ---: |
| 1-Hop Path Recall | **100.0%** | Run with `--run-llm` |
| 2-Hop Path Recall | **100.0%** | Run with `--run-llm` |
| 3-Hop Path Recall | **100.0%** | Run with `--run-llm` |
| 4-Hop Path Recall | **100.0%** | Run with `--run-llm` |
| Safe Negative Controls (0 FP) | **100.0%** | Run with `--run-llm` |
| Overall Precision | **100.0%** | — |
| Hallucinated Paths | **0** | — |
| Lethal Trifecta Accuracy | **100.0%** | — |
| Optimal Min-Cut Accuracy | **100.0%** | — |
| Median Latency | **0.66 ms** | — |

## Benchmark B: Layer 1 Neural Extraction Audit (12 Unstructured NL Specs)

- **Extractor Mode:** `heuristic_fallback`
- **Entity-Type Precision:** `100.0%`
- **Entity-Type Recall:** `100.0%`
- **Multi-Agent Count Accuracy:** `100.0%`
- **Private Data Detection Accuracy:** `100.0%`
- **Exfiltration Sink Detection Accuracy:** `100.0%`
- **Downstream Lethal Trifecta Agreement:** `100.0%`

> **Key Takeaway:** Even when Layer 2 (NetworkX) guarantees 100% deterministic graph reasoning, Layer 1 extraction from unstructured prose is imperfect—which is why AegisGraph renders inferred edges as **dashed lines** for human verification.

## Bonus: Real-World MCP Ecosystem Mini-Audit (16 Stacks)

- **Stacks with Lethal Trifecta:** `13/16`
- **Stacks with CVE / Advisory Hits:** `2/16`

| ID | Developer MCP Stack | Risk | Paths | Lethal Trifecta | CVEs / Advisories |
| :--- | :--- | :--- | ---: | :---: | :--- |
| E01 | Full-Stack Cursor (Filesystem + Postgres + GitHub + Fetch) | 85 (Critical) | 21 | YES | None |
| E02 | Indie SaaS (Supabase + Stripe + Playwright) | 87 (Critical) | 10 | YES | None |
| E03 | Enterprise Support (Atlassian + Slack + Postgres) | 91 (Critical) | 18 | YES | CVE-2026-27825 |
| E04 | DevOps SRE (Kubernetes + AWS + Sentry + Slack) | 89 (Critical) | 21 | YES | None |
| E05 | AI Researcher (Firecrawl + Brave Search + Filesystem + Memory) | 83 (Critical) | 18 | YES | None |
| E06 | Unsafe Docker Host Mount (docker run -v /:/host + Fetch) | 85 (Critical) | 6 | YES | None |
| E07 | Unsandboxed Shell + Notion + Gmail | 95 (Critical) | 12 | YES | CVE-2026-0756 |
| E08 | Cloudflare + Vercel + GitHub Deployer | 85 (Critical) | 14 | YES | None |
| E09 | Data Engineering (GCP BigQuery + Neon + Resend Email) | 82 (Critical) | 5 | YES | None |
| E10 | Frontend QA (Puppeteer + Linear + Sentry) | 85 (Critical) | 16 | YES | None |
| E11 | Knowledge Worker (Google Drive + Gmail + Notion) | 84 (Critical) | 15 | YES | None |
| E12 | Local Backend Dev (SQLite + Redis + Git + Context7) | 49 (Medium) | 3 | No | None |
| E13 | Community Bot (Discord + MongoDB + Exa Search) | 85 (Critical) | 15 | YES | None |
| E14 | GitLab CI + MySQL + Twilio Alerts | 85 (Critical) | 21 | YES | None |
| E15 | Hardened Read-Only Docs + Thinking (Safe Control 1) | 0 (Low) | 0 | No | None |
| E16 | Local Offline Notes Only (Filesystem + Memory, No Exfil) | 44 (Medium) | 2 | No | None |
