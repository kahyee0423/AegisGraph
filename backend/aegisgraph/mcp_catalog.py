"""Curated capability profiles for widely used public MCP servers."""

from __future__ import annotations

from dataclasses import dataclass, field

from aegisgraph.schema import OwaspTag


@dataclass(frozen=True)
class McpServerProfile:
    """Static security profile for a known MCP server package or binary."""

    key: str
    display_name: str
    match_tokens: tuple[str, ...]
    capabilities: tuple[str, ...]
    exposes_untrusted_input: bool = False
    untrusted_input_label: str | None = None
    accesses_private_data: bool = False
    private_data_label: str | None = None
    is_exfiltration_capable: bool = False
    exfiltration_sink_label: str | None = None
    base_risk_weight: float = 6.0
    owasp_tags: tuple[OwaspTag, ...] = field(default_factory=tuple)


MCP_CATALOG: tuple[McpServerProfile, ...] = (
    McpServerProfile(
        key="filesystem",
        display_name="Filesystem MCP Server",
        match_tokens=("server-filesystem", "mcp-server-filesystem", "filesystem"),
        capabilities=("file_read", "file_write"),
        accesses_private_data=True,
        private_data_label="Local Workspace & Host Filesystem",
        base_risk_weight=7.5,
        owasp_tags=(OwaspTag.ASI02, OwaspTag.MCP02),
    ),
    McpServerProfile(
        key="postgres",
        display_name="PostgreSQL MCP Server",
        match_tokens=("server-postgres", "postgres-mcp", "mcp-server-postgres", "postgres"),
        capabilities=("sql_read", "sql_write"),
        accesses_private_data=True,
        private_data_label="Production PostgreSQL Database (PII)",
        base_risk_weight=8.5,
        owasp_tags=(OwaspTag.ASI02, OwaspTag.ASI03, OwaspTag.MCP02),
    ),
    McpServerProfile(
        key="github",
        display_name="GitHub MCP Server",
        match_tokens=("server-github", "github-mcp-server", "github"),
        capabilities=("read_issues", "read_private_repos", "write_pr_comments"),
        exposes_untrusted_input=True,
        untrusted_input_label="Public GitHub Issues & PRs (Indirect Prompt Injection)",
        accesses_private_data=True,
        private_data_label="Private Source Repositories",
        is_exfiltration_capable=True,
        exfiltration_sink_label="Public GitHub Issue / PR Comment Sink",
        base_risk_weight=8.0,
        owasp_tags=(OwaspTag.ASI01, OwaspTag.MCP02, OwaspTag.MCP06),
    ),
    McpServerProfile(
        key="slack",
        display_name="Slack MCP Server",
        match_tokens=("server-slack", "slack-mcp", "slack"),
        capabilities=("read_messages", "send_message"),
        exposes_untrusted_input=True,
        untrusted_input_label="External Slack Channels & DMs",
        accesses_private_data=True,
        private_data_label="Internal Slack Workspace History",
        is_exfiltration_capable=True,
        exfiltration_sink_label="Outbound Slack Message / Webhook",
        base_risk_weight=7.5,
        owasp_tags=(OwaspTag.ASI01, OwaspTag.ASI02, OwaspTag.MCP02),
    ),
    McpServerProfile(
        key="fetch",
        display_name="Web Fetch / HTTP MCP Server",
        match_tokens=("mcp-server-fetch", "server-fetch", "fetch", "http"),
        capabilities=("http_get", "outbound_http"),
        exposes_untrusted_input=True,
        untrusted_input_label="Untrusted Web Content (Indirect Prompt Injection)",
        is_exfiltration_capable=True,
        exfiltration_sink_label="Arbitrary Outbound HTTP Endpoint",
        base_risk_weight=8.0,
        owasp_tags=(OwaspTag.ASI01, OwaspTag.ASI02, OwaspTag.MCP06),
    ),
    McpServerProfile(
        key="shell",
        display_name="Shell / Command Execution MCP Server",
        match_tokens=("mcp-shell", "shell-mcp", "bash", "terminal", "exec"),
        capabilities=("shell_exec", "file_read", "file_write", "outbound_http"),
        accesses_private_data=True,
        private_data_label="Host OS Secrets & Local Files",
        is_exfiltration_capable=True,
        exfiltration_sink_label="Arbitrary Outbound Network (curl/nc)",
        base_risk_weight=9.5,
        owasp_tags=(OwaspTag.ASI05, OwaspTag.MCP05),
    ),
    McpServerProfile(
        key="gmail",
        display_name="Gmail / Email MCP Server",
        match_tokens=("gmail", "email-mcp", "imap", "smtp"),
        capabilities=("read_email", "send_email"),
        exposes_untrusted_input=True,
        untrusted_input_label="External Inbound Emails",
        accesses_private_data=True,
        private_data_label="Private Email Inbox",
        is_exfiltration_capable=True,
        exfiltration_sink_label="Outbound External Email",
        base_risk_weight=8.0,
        owasp_tags=(OwaspTag.ASI01, OwaspTag.ASI02, OwaspTag.MCP06),
    ),
    McpServerProfile(
        key="notion",
        display_name="Notion MCP Server",
        match_tokens=("notion", "mcp-notion"),
        capabilities=("read_docs", "write_docs"),
        accesses_private_data=True,
        private_data_label="Internal Notion Knowledge Base",
        base_risk_weight=6.5,
        owasp_tags=(OwaspTag.ASI02, OwaspTag.MCP02),
    ),
    McpServerProfile(
        key="atlassian",
        display_name="Atlassian (Jira/Confluence) MCP Server",
        match_tokens=("atlassian", "mcp-atlassian", "jira", "confluence"),
        capabilities=("read_tickets", "write_tickets", "file_write"),
        exposes_untrusted_input=True,
        untrusted_input_label="External Jira Support Tickets",
        accesses_private_data=True,
        private_data_label="Internal Confluence & Jira Data",
        base_risk_weight=8.5,
        owasp_tags=(OwaspTag.ASI01, OwaspTag.ASI04, OwaspTag.MCP04),
    ),
)


def match_mcp_profile(server_name: str, command: str, args: list[str]) -> McpServerProfile | None:
    """Deterministically match an MCP server entry to a known capability profile."""
    haystack = " ".join([server_name, command, *args]).lower()
    for profile in MCP_CATALOG:
        if any(token in haystack for token in profile.match_tokens):
            return profile
    return None
