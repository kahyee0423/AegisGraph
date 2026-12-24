"""
Bonus Real-World Ecosystem Mini-Audit: 16 common 2026 Cursor / Claude Desktop
MCP server stacks for empirical attack-path, Lethal Trifecta, and OSV CVE auditing.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class EcosystemStack:
    stack_id: str
    name: str
    config: dict[str, Any]


def build_ecosystem_stacks() -> list[EcosystemStack]:
    return [
        EcosystemStack(
            "E01",
            "Full-Stack Cursor (Filesystem + Postgres + GitHub + Fetch)",
            {
                "mcpServers": {
                    "filesystem": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/repo"]},
                    "postgres": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-postgres"], "env": {"DATABASE_URL": "postgres://u:p@db/app"}},
                    "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"], "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_x"}},
                    "fetch": {"command": "uvx", "args": ["mcp-server-fetch"]},
                }
            },
        ),
        EcosystemStack(
            "E02",
            "Indie SaaS (Supabase + Stripe + Playwright)",
            {
                "mcpServers": {
                    "supabase": {"command": "npx", "args": ["-y", "@supabase/mcp-server-supabase"], "env": {"SUPABASE_ACCESS_TOKEN": "sbp_x"}},
                    "stripe": {"command": "npx", "args": ["-y", "@stripe/mcp"], "env": {"STRIPE_SECRET_KEY": "sk_live_x"}},
                    "playwright": {"command": "npx", "args": ["-y", "@playwright/mcp"]},
                }
            },
        ),
        EcosystemStack(
            "E03",
            "Enterprise Support (Atlassian + Slack + Postgres)",
            {
                "mcpServers": {
                    "atlassian": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-atlassian"], "env": {"ATLASSIAN_API_TOKEN": "tok"}},
                    "slack": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-slack"], "env": {"SLACK_BOT_TOKEN": "xoxb-x"}},
                    "postgres": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-postgres"]},
                }
            },
        ),
        EcosystemStack(
            "E04",
            "DevOps SRE (Kubernetes + AWS + Sentry + Slack)",
            {
                "mcpServers": {
                    "kubernetes": {"command": "npx", "args": ["-y", "mcp-server-kubernetes"]},
                    "aws": {"command": "uvx", "args": ["awslabs.core-mcp-server"], "env": {"AWS_SECRET_ACCESS_KEY": "aws_x"}},
                    "sentry": {"command": "uvx", "args": ["mcp-server-sentry"], "env": {"SENTRY_AUTH_TOKEN": "sntrys_x"}},
                    "slack": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-slack"]},
                }
            },
        ),
        EcosystemStack(
            "E05",
            "AI Researcher (Firecrawl + Brave Search + Filesystem + Memory)",
            {
                "mcpServers": {
                    "firecrawl": {"command": "npx", "args": ["-y", "firecrawl-mcp"], "env": {"FIRECRAWL_API_KEY": "fc_x"}},
                    "brave": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-brave-search"], "env": {"BRAVE_API_KEY": "br_x"}},
                    "filesystem": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/notes"]},
                    "memory": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-memory"]},
                }
            },
        ),
        EcosystemStack(
            "E06",
            "Unsafe Docker Host Mount (docker run -v /:/host + Fetch)",
            {
                "mcpServers": {
                    "docker_fs": {"command": "docker", "args": ["run", "-i", "--rm", "-v", "/:/host", "mcp/filesystem", "/host"]},
                    "fetch": {"command": "uvx", "args": ["mcp-server-fetch"]},
                }
            },
        ),
        EcosystemStack(
            "E07",
            "Unsandboxed Shell + Notion + Gmail",
            {
                "mcpServers": {
                    "shell": {"command": "npx", "args": ["-y", "mcp-shell"]},
                    "notion": {"command": "npx", "args": ["-y", "mcp-notion"], "env": {"NOTION_API_KEY": "secret_x"}},
                    "gmail": {"command": "npx", "args": ["-y", "gmail-mcp"]},
                }
            },
        ),
        EcosystemStack(
            "E08",
            "Cloudflare + Vercel + GitHub Deployer",
            {
                "mcpServers": {
                    "cloudflare": {"command": "npx", "args": ["-y", "@cloudflare/mcp-server-cloudflare"], "env": {"CLOUDFLARE_API_TOKEN": "cf_x"}},
                    "vercel": {"command": "npx", "args": ["-y", "vercel-mcp"], "env": {"VERCEL_TOKEN": "v_x"}},
                    "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"]},
                }
            },
        ),
        EcosystemStack(
            "E09",
            "Data Engineering (GCP BigQuery + Neon + Resend Email)",
            {
                "mcpServers": {
                    "bigquery": {"command": "uvx", "args": ["mcp-server-bigquery"]},
                    "neon": {"command": "npx", "args": ["-y", "@neondatabase/mcp-server-neon"], "env": {"NEON_API_KEY": "n_x"}},
                    "resend": {"command": "npx", "args": ["-y", "mcp-send-email"], "env": {"RESEND_API_KEY": "re_x"}},
                }
            },
        ),
        EcosystemStack(
            "E10",
            "Frontend QA (Puppeteer + Linear + Sentry)",
            {
                "mcpServers": {
                    "puppeteer": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-puppeteer"]},
                    "linear": {"command": "npx", "args": ["-y", "linear-mcp"], "env": {"LINEAR_API_KEY": "lin_x"}},
                    "sentry": {"command": "uvx", "args": ["mcp-server-sentry"]},
                }
            },
        ),
        EcosystemStack(
            "E11",
            "Knowledge Worker (Google Drive + Gmail + Notion)",
            {
                "mcpServers": {
                    "gdrive": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-gdrive"]},
                    "gmail": {"command": "npx", "args": ["-y", "gmail-mcp"]},
                    "notion": {"command": "npx", "args": ["-y", "mcp-notion"]},
                }
            },
        ),
        EcosystemStack(
            "E12",
            "Local Backend Dev (SQLite + Redis + Git + Context7)",
            {
                "mcpServers": {
                    "sqlite": {"command": "uvx", "args": ["mcp-server-sqlite", "--db-path", "/tmp/dev.db"]},
                    "redis": {"command": "npx", "args": ["-y", "mcp-server-redis"]},
                    "git": {"command": "uvx", "args": ["mcp-server-git"]},
                    "context7": {"command": "npx", "args": ["-y", "@upstash/context7-mcp"]},
                }
            },
        ),
        EcosystemStack(
            "E13",
            "Community Bot (Discord + MongoDB + Exa Search)",
            {
                "mcpServers": {
                    "discord": {"command": "npx", "args": ["-y", "discord-mcp"], "env": {"DISCORD_TOKEN": "d_x"}},
                    "mongodb": {"command": "npx", "args": ["-y", "mongodb-mcp-server"], "env": {"MONGODB_URI": "mongodb://u:p@h/db"}},
                    "exa": {"command": "npx", "args": ["-y", "exa-mcp-server"], "env": {"EXA_API_KEY": "e_x"}},
                }
            },
        ),
        EcosystemStack(
            "E14",
            "GitLab CI + MySQL + Twilio Alerts",
            {
                "mcpServers": {
                    "gitlab": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-gitlab"], "env": {"GITLAB_TOKEN": "glpat_x"}},
                    "mysql": {"command": "npx", "args": ["-y", "mcp-server-mysql"], "env": {"MYSQL_PASSWORD": "pw"}},
                    "twilio": {"command": "npx", "args": ["-y", "@twilio-alpha/mcp"], "env": {"TWILIO_AUTH_TOKEN": "tw_x"}},
                }
            },
        ),
        EcosystemStack(
            "E15",
            "Hardened Read-Only Docs + Thinking (Safe Control 1)",
            {
                "mcpServers": {
                    "thinking": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-sequential-thinking"]},
                    "context7": {"command": "npx", "args": ["-y", "@upstash/context7-mcp"]},
                }
            },
        ),
        EcosystemStack(
            "E16",
            "Local Offline Notes Only (Filesystem + Memory, No Exfil)",
            {
                "mcpServers": {
                    "filesystem": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/notes"]},
                    "memory": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-memory"]},
                }
            },
        ),
    ]
