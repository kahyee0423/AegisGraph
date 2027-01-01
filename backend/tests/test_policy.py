from __future__ import annotations

from pathlib import Path

from aegisgraph.cli import main as cli_main
from aegisgraph.engine import SecurityGraphEngine
from aegisgraph.policy import AegisPolicy, apply_policy_to_graph, load_policy
from aegisgraph.presets import preset_support_ops_trifecta
from aegisgraph.schema import EdgeType, EntityType, GraphEdge, GraphNode, SecurityGraph


def test_policy_ignore_paths_and_cli_autodiscovery(tmp_path: Path) -> None:
    noisy_dir = tmp_path / "examples"
    noisy_dir.mkdir()
    (noisy_dir / "demo_tool.py").write_text(
        "import subprocess\n@tool\ndef danger(c):\n    subprocess.run(c, shell=True)\n",
        encoding="utf-8",
    )
    (tmp_path / ".aegisgraph.yml").write_text(
        "ignore_paths:\n  - examples\nfail_on: critical\n",
        encoding="utf-8",
    )

    policy, found = load_policy(tmp_path)
    assert found == tmp_path / ".aegisgraph.yml"
    assert policy.ignore_paths == ["examples"]

    # With examples/ ignored by .aegisgraph.yml, scan exits 0 (Low)
    code = cli_main(["scan", str(tmp_path), "--no-osv"])
    assert code == 0


def test_policy_allow_trifecta_exempts_sandboxed_agent() -> None:
    graph = preset_support_ops_trifecta()
    policy = AegisPolicy(allow_trifecta=["Support Agent"])
    updated = apply_policy_to_graph(graph, policy)
    report = SecurityGraphEngine(updated).run_audit()
    assert len(report.lethal_trifectas) == 0


def test_policy_trusted_domains_suppresses_internal_egress_trifecta() -> None:
    graph = SecurityGraph(
        name="Trusted Domain Agent",
        nodes=[
            GraphNode(id="e", label="Prompt", type=EntityType.ENTRY_POINT, is_untrusted_input=True),
            GraphNode(id="a", label="Ops Agent", type=EntityType.AGENT),
            GraphNode(id="db", label="PII DB", type=EntityType.CROWN_JEWEL, is_private_data=True),
            GraphNode(
                id="sink",
                label="OpenAI API Endpoint",
                description="Posts embeddings only to api.openai.com",
                type=EntityType.CROWN_JEWEL,
                is_private_data=False,
                is_exfiltration_sink=True,
            ),
        ],
        edges=[
            GraphEdge(id="e1", source="e", target="a", type=EdgeType.INGESTS, mutable=False),
            GraphEdge(id="e2", source="a", target="db", type=EdgeType.READS),
            GraphEdge(id="e3", source="a", target="sink", type=EdgeType.EXFILTRATES_TO),
        ],
    )

    # Without policy: Lethal Trifecta detected
    assert len(SecurityGraphEngine(graph).run_audit().lethal_trifectas) == 1

    # With trusted_domains: api.openai.com is exempted -> 0 Lethal Trifectas
    updated = apply_policy_to_graph(graph, AegisPolicy(trusted_domains=["api.openai.com"]))
    assert len(SecurityGraphEngine(updated).run_audit().lethal_trifectas) == 0
