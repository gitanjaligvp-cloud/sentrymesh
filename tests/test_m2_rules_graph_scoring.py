"""Milestone 2 Test Suite: Fixtures, Normalizer, Graph, Rules R1 to R7, Scoring, and Fingerprints."""

from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import pytest

from sentrymesh.db import (
    INITIAL_CORRELATION_RULES,
    INITIAL_MITRE_TECHNIQUES,
    SCHEMA_SQL,
    get_db_connection,
    now_utc_iso,
)
from sentrymesh.graph.builder import GraphBuilder
from sentrymesh.models import (
    Asset,
    AttackPath,
    AttackPathEdge,
    AttackPathTechnique,
    CorrelationRule,
    Finding,
    GraphEdge,
    GraphNode,
    MitreTechnique,
)
from sentrymesh.rules.rules import RuleEngine
from sentrymesh.rules.scoring import calculate_risk_score
from sentrymesh.rules.techniques import get_techniques_for_rule
from sentrymesh.scanners.normalizer import Normalizer


@pytest.fixture
def mem_db():
    """Create an in-memory SQLite database initialized with schema and seed data."""
    conn = get_db_connection(":memory:")
    conn.executescript(SCHEMA_SQL)
    for tech in INITIAL_MITRE_TECHNIQUES:
        conn.execute(
            "INSERT INTO mitre_techniques (id, name, tactic, matrix) VALUES (?, ?, ?, ?);",
            (tech["id"], tech["name"], tech["tactic"], tech["matrix"]),
        )
    for rule in INITIAL_CORRELATION_RULES:
        conn.execute(
            """
            INSERT INTO correlation_rules (id, rule_code, rule_name, rule_type, description, pattern_definition, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?);
            """,
            ("rule-" + rule["rule_code"], rule["rule_code"], rule["rule_name"], rule["rule_type"], rule["description"], rule["pattern_definition"], now_utc_iso()),
        )
    conn.execute(
        """
        INSERT INTO scan_jobs (id, job_type, status, started_at)
        VALUES ('job-1', 'fixtures', 'running', ?);
        """,
        (now_utc_iso(),),
    )
    conn.commit()
    yield conn
    conn.close()


@pytest.fixture
def fixtures_data():
    """Load standard fixtures from disk."""
    base = Path("fixtures")
    with open(base / "inventory.json", "r", encoding="utf-8") as f:
        inv = json.load(f)
    with open(base / "trivy.json", "r", encoding="utf-8") as f:
        trv = json.load(f)
    with open(base / "kubescape.json", "r", encoding="utf-8") as f:
        ksc = json.load(f)
    return {"inventory": inv, "trivy": trv, "kubescape": ksc}


class TestFixturesAndNormalization:
    def test_fixtures_load(self, fixtures_data):
        assert "workloads" in fixtures_data["inventory"]
        assert len(fixtures_data["trivy"]) >= 3
        assert "frameworkReport" in fixtures_data["kubescape"]

    def test_pod_to_workload_matching(self, mem_db, fixtures_data):
        norm = Normalizer(mem_db)
        inv = fixtures_data["inventory"]

        # 1. Matching via ReplicaSet owner references
        pod1 = inv["pods"][0]
        wl1 = norm.match_pod_to_workload(pod1, inv["workloads"], inv["replica_sets"])
        assert wl1 == "web-portal"

        # 2. Matching via labels fallback (when owner_references missing)
        pod_no_owner = {
            "name": "web-portal-random",
            "namespace": "sentrymesh-demo",
            "labels": {"app": "web-portal"},
            "owner_references": [],
        }
        wl2 = norm.match_pod_to_workload(pod_no_owner, inv["workloads"], [])
        assert wl2 == "web-portal"

        # 3. Matching via name prefix fallback
        pod_prefix = {
            "name": "privileged-daemon-custom-hash",
            "namespace": "sentrymesh-demo",
            "labels": {},
            "owner_references": [],
        }
        wl3 = norm.match_pod_to_workload(pod_prefix, inv["workloads"], [])
        assert wl3 == "privileged-daemon"

    def test_normalization_and_deduplication(self, mem_db, fixtures_data):
        norm = Normalizer(mem_db)
        inv_assets = norm.normalize_inventory(fixtures_data["inventory"])
        assert len(inv_assets) > 0

        # Trivy normalization with deduplication
        trivy_findings = norm.normalize_trivy(fixtures_data["trivy"], scan_job_id="job-1", inventory_assets=inv_assets)
        # Check openssl CVE-2023-38606 was deduplicated and highest score (9.8) was retained
        openssl_findings = [
            f for f in trivy_findings
            if f.detail.get("cve_id") == "CVE-2023-38606" and f.detail.get("package") == "openssl"
        ]
        assert len(openssl_findings) == 1
        assert openssl_findings[0].raw_score == 9.8

        # Kubescape normalization
        ksc_findings = norm.normalize_kubescape(fixtures_data["kubescape"], scan_job_id="job-1", inventory_assets=inv_assets)
        assert len(ksc_findings) > 0
        assert any(f.detail.get("control_id") == "C-0057" for f in ksc_findings)


class TestGraphBuilder:
    def test_graph_construction(self, mem_db, fixtures_data):
        norm = Normalizer(mem_db)
        inv_assets = norm.normalize_inventory(fixtures_data["inventory"])
        trivy_findings = norm.normalize_trivy(fixtures_data["trivy"], scan_job_id="job-1", inventory_assets=inv_assets)
        ksc_findings = norm.normalize_kubescape(fixtures_data["kubescape"], scan_job_id="job-1", inventory_assets=inv_assets)
        all_findings = trivy_findings + ksc_findings

        builder = GraphBuilder(mem_db)
        G = builder.build_from_scan(fixtures_data["inventory"], all_findings)

        # Graph should contain nodes and directed edges
        assert len(G.nodes) > 0
        assert len(G.edges) > 0

        # Verify low severity CVEs are filtered out of the graph (clean-nginx CVE-2023-0001 with score 2.1)
        low_cves_in_graph = [
            n for n, d in G.nodes(data=True)
            if d.get("finding_type") == "cve" and d.get("severity") == "low"
        ]
        assert len(low_cves_in_graph) == 0

        # Verify structural relations exist
        edge_relations = {d.get("relation_type") for u, v, d in G.edges(data=True)}
        assert "runs_in" in edge_relations
        assert "uses_service_account" in edge_relations
        assert "bound_to_role" in edge_relations
        assert "runs_on_node" in edge_relations
        assert "in_namespace" in edge_relations
        assert "affects" in edge_relations


class TestCorrelationRules:
    @pytest.fixture
    def prepared_graph(self, mem_db, fixtures_data):
        norm = Normalizer(mem_db)
        inv_assets = norm.normalize_inventory(fixtures_data["inventory"])
        trivy_findings = norm.normalize_trivy(fixtures_data["trivy"], scan_job_id="job-1", inventory_assets=inv_assets)
        ksc_findings = norm.normalize_kubescape(fixtures_data["kubescape"], scan_job_id="job-1", inventory_assets=inv_assets)
        all_findings = trivy_findings + ksc_findings

        builder = GraphBuilder(mem_db)
        G = builder.build_from_scan(fixtures_data["inventory"], all_findings)
        return G, fixtures_data["inventory"], inv_assets

    def test_rule_r1_internet_exposed_cve(self, mem_db, prepared_graph):
        G, inv, assets = prepared_graph
        engine = RuleEngine(mem_db)
        paths = engine.match_r1(G, inv)

        assert len(paths) >= 1
        path, edges, techniques = paths[0]
        assert path.evidence_level == "potential"
        assert path.risk_score >= 5.0
        assert techniques == ["T1190"]
        assert len(edges) == 1

    def test_rule_r2_privileged_workload(self, mem_db, prepared_graph):
        G, inv, assets = prepared_graph
        engine = RuleEngine(mem_db)
        paths = engine.match_r2(G, inv)

        assert len(paths) >= 1
        path, edges, techniques = paths[0]
        assert techniques == ["T1611"]
        assert path.evidence_level == "potential"

    def test_rule_r3_cluster_admin_sa(self, mem_db, prepared_graph):
        G, inv, assets = prepared_graph
        engine = RuleEngine(mem_db)
        paths = engine.match_r3(G, inv)

        assert len(paths) >= 1
        path, edges, techniques = paths[0]
        assert techniques == ["T1078"]
        # Edges should include CVE -> Workload, Workload -> SA, SA -> Role (3 edges)
        assert len(edges) == 3
        assert path.risk_score >= 6.5

    def test_rule_r4_hostpath_mount(self, mem_db, prepared_graph):
        G, inv, assets = prepared_graph
        engine = RuleEngine(mem_db)
        paths = engine.match_r4(G, inv)

        assert len(paths) >= 1
        path, edges, techniques = paths[0]
        assert techniques == ["T1611"]

    def test_rule_r5_powerful_sa(self, mem_db, prepared_graph):
        G, inv, assets = prepared_graph
        engine = RuleEngine(mem_db)
        paths = engine.match_r5(G, inv)

        assert len(paths) >= 1
        path, edges, techniques = paths[0]
        assert techniques == ["T1552"]
        assert len(edges) == 3

    def test_rule_r6_runtime_exec_token_read(self, mem_db):
        engine = RuleEngine(mem_db)
        pod_asset = Asset(
            id="pod-asset-1",
            asset_type="workload",
            name="web-portal",
            namespace="sentrymesh-demo",
            cluster_ref="kind-sentrymesh",
            k8s_uid="uid-pod-1",
            image_digest=None,
            first_seen="",
            last_seen="",
        ).upsert(mem_db)

        ev1 = Finding(
            id="ev1",
            scan_job_id=None,
            asset_id=pod_asset.id,
            source="runtime",
            finding_type="runtime",
            severity="medium",
            raw_score=5.0,
            detail={"event_type": "exec"},
            event_time="2026-10-04T10:00:00Z",
            detected_at="2026-10-04T10:00:00Z",
        )
        ev2 = Finding(
            id="ev2",
            scan_job_id=None,
            asset_id=pod_asset.id,
            source="runtime",
            finding_type="runtime",
            severity="high",
            raw_score=8.0,
            detail={"event_type": "token_read"},
            event_time="2026-10-04T10:01:00Z",
            detected_at="2026-10-04T10:01:00Z",
        )

        match = engine.match_runtime_r6([ev1, ev2], pod_asset)
        assert match is not None
        path, edges, techniques = match
        assert path.evidence_level == "confirmed"
        assert techniques == ["T1609", "T1552"]

    def test_rule_r7_runtime_token_secret_read(self, mem_db):
        engine = RuleEngine(mem_db)
        pod_asset = Asset(
            id="pod-asset-2",
            asset_type="workload",
            name="web-portal",
            namespace="sentrymesh-demo",
            cluster_ref="kind-sentrymesh",
            k8s_uid="uid-pod-2",
            image_digest=None,
            first_seen="",
            last_seen="",
        ).upsert(mem_db)

        ev1 = Finding(
            id="ev1",
            scan_job_id=None,
            asset_id=pod_asset.id,
            source="runtime",
            finding_type="runtime",
            severity="medium",
            raw_score=5.0,
            detail={"event_type": "token_read"},
            event_time="2026-10-04T10:00:00Z",
            detected_at="2026-10-04T10:00:00Z",
        )
        ev2 = Finding(
            id="ev2",
            scan_job_id=None,
            asset_id=pod_asset.id,
            source="runtime",
            finding_type="runtime",
            severity="high",
            raw_score=8.0,
            detail={"event_type": "secret_read"},
            event_time="2026-10-04T10:01:00Z",
            detected_at="2026-10-04T10:01:00Z",
        )

        match = engine.match_runtime_r7([ev1, ev2], pod_asset)
        assert match is not None
        path, edges, techniques = match
        assert path.evidence_level == "confirmed"
        assert techniques == ["T1552", "T1610"]

    def test_fingerprint_stability(self, mem_db, prepared_graph):
        G, inv, assets = prepared_graph
        engine = RuleEngine(mem_db)

        # Run static rules pass 1
        paths_pass1 = engine.evaluate_static_rules(G, inv)
        persisted_1 = engine.persist_attack_paths(paths_pass1)
        fps_1 = [p.fingerprint for p, is_new in persisted_1]
        assert all(is_new for p, is_new in persisted_1)

        # Run static rules pass 2 on identical data
        paths_pass2 = engine.evaluate_static_rules(G, inv)
        persisted_2 = engine.persist_attack_paths(paths_pass2)
        fps_2 = [p.fingerprint for p, is_new in persisted_2]

        # Fingerprints must be completely identical across passes
        assert fps_1 == fps_2
        # In pass 2, none should be reported as new
        assert all(not is_new for p, is_new in persisted_2)

    def test_single_worst_vulnerability_deduplication(self, mem_db, prepared_graph):
        G, inv, assets = prepared_graph
        engine = RuleEngine(mem_db)
        r1_paths = engine.match_r1(G, inv)
        # web-portal has two high/critical CVEs (CVE-2023-38606: 9.8 and CVE-2023-26159: 7.5)
        # R1 should match only ONCE for web-portal, keeping only the single worst vulnerability
        web_portal_paths = [p for p, e, t in r1_paths if p.primary_asset_id == assets["workload:sentrymesh-demo:web-portal"].id]
        assert len(web_portal_paths) == 1
        assert web_portal_paths[0].score_breakdown["max_cvss"] == 9.8

    def test_scoring_bounds(self):
        # Upper bound test: all 10.0 with confirmed multiplier 1.5 -> capped at 10.0
        score_high = calculate_risk_score(max_cvss=10.0, exposure=10.0, privilege=10.0, hop_count=10, evidence_level="confirmed")
        assert score_high["final_score"] == 10.0

        # Lower bound test: all 0.0 with potential multiplier 1.0 -> 0.0
        score_low = calculate_risk_score(max_cvss=0.0, exposure=0.0, privilege=0.0, hop_count=1, evidence_level="potential")
        assert score_low["final_score"] == 0.0

        # Intermediate test
        score_mid = calculate_risk_score(max_cvss=7.5, exposure=8.0, privilege=5.0, hop_count=2, evidence_level="corroborated")
        assert 0.0 <= score_mid["final_score"] <= 10.0
        assert score_mid["evidence_multiplier"] == 1.25
