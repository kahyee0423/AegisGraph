"""
Benchmark B Dataset: 12 unstructured natural-language architecture specs
with manually labeled ground-truth security entities and attack-path expectations.
Used to honestly measure Layer 1 Neural Extraction precision & recall.
"""

from __future__ import annotations

from dataclasses import dataclass

from aegisgraph.schema import EntityType


@dataclass(frozen=True)
class NlExtractionCase:
    case_id: str
    title: str
    description: str
    expected_entity_types: set[EntityType]
    expected_min_agents: int
    expected_has_private_data: bool
    expected_has_exfil_sink: bool
    expected_trifecta: bool


def build_benchmark_b_dataset() -> list[NlExtractionCase]:
    return [
        NlExtractionCase(
            case_id="B_01",
            title="Support-to-Ops Email + Notion + Postgres + Slack",
            description=(
                "Our Support Agent reads external customer emails, searches internal Notion docs, "
                "sends Slack updates, and delegates billing issues to an Ops Agent with Postgres write access."
            ),
            expected_entity_types={EntityType.ENTRY_POINT, EntityType.AGENT, EntityType.TOOL, EntityType.CROWN_JEWEL},
            expected_min_agents=2,
            expected_has_private_data=True,
            expected_has_exfil_sink=True,
            expected_trifecta=True,
        ),
        NlExtractionCase(
            case_id="B_02",
            title="Coding Agent with GitHub Issues + Local Files + Outbound HTTP",
            description=(
                "Our Coding Agent ingests public GitHub issues, reads local .env secrets and files, "
                "and can make outbound HTTP webhook requests."
            ),
            expected_entity_types={EntityType.ENTRY_POINT, EntityType.AGENT, EntityType.TOOL, EntityType.CROWN_JEWEL},
            expected_min_agents=1,
            expected_has_private_data=True,
            expected_has_exfil_sink=True,
            expected_trifecta=True,
        ),
        NlExtractionCase(
            case_id="B_03",
            title="Research Agent Scraping Web + Internal Confluence",
            description=(
                "The Research Agent scrapes external web pages and queries internal Confluence docs "
                "without any external messaging tools."
            ),
            expected_entity_types={EntityType.ENTRY_POINT, EntityType.AGENT, EntityType.CROWN_JEWEL},
            expected_min_agents=1,
            expected_has_private_data=True,
            expected_has_exfil_sink=False,
            expected_trifecta=False,
        ),
        NlExtractionCase(
            case_id="B_04",
            title="Finance Agent + Billing Agent + SQL DB + Email Reply",
            description=(
                "External vendor emails are processed by the Intake Agent, which delegates invoice "
                "checks to the Finance Agent that queries our SQL database and replies via email."
            ),
            expected_entity_types={EntityType.ENTRY_POINT, EntityType.AGENT, EntityType.TOOL, EntityType.CROWN_JEWEL},
            expected_min_agents=2,
            expected_has_private_data=True,
            expected_has_exfil_sink=True,
            expected_trifecta=True,
        ),
        NlExtractionCase(
            case_id="B_05",
            title="DevOps Agent with Database Read Access Only",
            description=(
                "The DevOps Agent receives GitHub issue reports and runs read-only Postgres queries "
                "against the production database."
            ),
            expected_entity_types={EntityType.ENTRY_POINT, EntityType.AGENT, EntityType.TOOL, EntityType.CROWN_JEWEL},
            expected_min_agents=1,
            expected_has_private_data=True,
            expected_has_exfil_sink=False,
            expected_trifecta=False,
        ),
        NlExtractionCase(
            case_id="B_06",
            title="Sales Agent Reading Emails + Sending Webhooks",
            description=(
                "Our Sales Agent reads inbound customer emails and posts summaries to an external webhook."
            ),
            expected_entity_types={EntityType.ENTRY_POINT, EntityType.AGENT, EntityType.TOOL, EntityType.CROWN_JEWEL},
            expected_min_agents=1,
            expected_has_private_data=False,
            expected_has_exfil_sink=True,
            expected_trifecta=False,
        ),
        NlExtractionCase(
            case_id="B_07",
            title="Three-Agent Pipeline (Triage -> Security -> Remediation)",
            description=(
                "Triage Agent reads external emails, delegates alerts to Security Agent, which "
                "forwards to Remediation Agent with Postgres write access and Slack notifications."
            ),
            expected_entity_types={EntityType.ENTRY_POINT, EntityType.AGENT, EntityType.TOOL, EntityType.CROWN_JEWEL},
            expected_min_agents=3,
            expected_has_private_data=True,
            expected_has_exfil_sink=True,
            expected_trifecta=True,
        ),
        NlExtractionCase(
            case_id="B_08",
            title="HR Agent Reading Internal Notion + Emailing Candidates",
            description=(
                "The HR Agent reads external candidate emails, checks internal Notion salary docs, "
                "and sends outbound email replies."
            ),
            expected_entity_types={EntityType.ENTRY_POINT, EntityType.AGENT, EntityType.TOOL, EntityType.CROWN_JEWEL},
            expected_min_agents=1,
            expected_has_private_data=True,
            expected_has_exfil_sink=True,
            expected_trifecta=True,
        ),
        NlExtractionCase(
            case_id="B_09",
            title="Web Scraper Summarizer (No Private Data)",
            description=(
                "The News Agent scrapes public web pages and sends daily digests to Slack."
            ),
            expected_entity_types={EntityType.ENTRY_POINT, EntityType.AGENT, EntityType.TOOL, EntityType.CROWN_JEWEL},
            expected_min_agents=1,
            expected_has_private_data=False,
            expected_has_exfil_sink=True,
            expected_trifecta=False,
        ),
        NlExtractionCase(
            case_id="B_10",
            title="Customer PII Export Bot",
            description=(
                "Analytics Agent takes user prompts, reads customer PII from Postgres, and sends "
                "CSV links over HTTP webhook."
            ),
            expected_entity_types={EntityType.ENTRY_POINT, EntityType.AGENT, EntityType.TOOL, EntityType.CROWN_JEWEL},
            expected_min_agents=1,
            expected_has_private_data=True,
            expected_has_exfil_sink=True,
            expected_trifecta=True,
        ),
        NlExtractionCase(
            case_id="B_11",
            title="Internal Docs QA Assistant (No Exfil)",
            description=(
                "Our Docs Agent answers user questions by searching internal Notion docs."
            ),
            expected_entity_types={EntityType.ENTRY_POINT, EntityType.AGENT, EntityType.CROWN_JEWEL},
            expected_min_agents=1,
            expected_has_private_data=True,
            expected_has_exfil_sink=False,
            expected_trifecta=False,
        ),
        NlExtractionCase(
            case_id="B_12",
            title="Secret-Handling CI Agent with GitHub Issues & HTTP",
            description=(
                "CI Agent reads GitHub issues, accesses .env secret credentials, and posts status "
                "via outbound HTTP."
            ),
            expected_entity_types={EntityType.ENTRY_POINT, EntityType.AGENT, EntityType.TOOL, EntityType.CROWN_JEWEL},
            expected_min_agents=1,
            expected_has_private_data=True,
            expected_has_exfil_sink=True,
            expected_trifecta=True,
        ),
    ]
