"""Domain invariant probe: final selection blocks only pairwise >= 0.70 against selected picks, not chains."""

from pathlib import Path
from tempfile import TemporaryDirectory

from alpha_factory.candidates import CandidateRepository, ProductRouter
from alpha_factory.capabilities import canonical_settings_hash
from alpha_factory.data_catalog import CatalogRepository
from alpha_factory.domain import (
    CheckOutcome,
    ConsultantTestReport,
    GateStatus,
    ProductDecision,
    ProductDecisionStatus,
    ProductLane,
    Scope,
    SimulationSettingsV2,
)
from alpha_factory.evidence import CorrelationEvidenceRepository
from alpha_factory.recordsets import RecordsetRepository
from alpha_factory.simulation import SimulationGroup, SimulationOutcome, SimulationRepository, SimulationRequest
from alpha_factory.simulation.cache import simulation_key
from alpha_factory.workflows import ConsultantWorkflowRunner, WorkflowRepository


class _ChainAnalyzer:
    def compute_correlation(self, a, b):
        return (0.60 if frozenset((a, b)) == frozenset(("Aa", "Ac")) else 0.75, 100)


with TemporaryDirectory() as tmp:
    tmp_path = Path(tmp)
    runner = ConsultantWorkflowRunner(
        candidate_repository=CandidateRepository(tmp_path / "c.db"),
        simulation_repository=SimulationRepository(tmp_path / "s.db"),
        catalog_repository=CatalogRepository(tmp_path / "cat.db"),
        workflow_repository=WorkflowRepository(tmp_path / "w.db"),
        correlation_repository=CorrelationEvidenceRepository(tmp_path / "corr.db"),
        recordset_repository=RecordsetRepository(tmp_path / "records.db"),
        factor_analyzer=_ChainAnalyzer(),
    )

    def _report(request, outcome):
        checks = {
            gate.gate_id: CheckOutcome(gate_id=gate.gate_id, name=gate.gate_id, status=GateStatus.PASS)
            for gate in runner.policy_bundles[request.product_lane].gates
        }
        for metric, gate_id in (
            ("self_correlation", "SELF_CORRELATION"),
            ("prod_correlation", "PROD_CORRELATION"),
            ("power_pool_correlation", "POWERPOOL_CORRELATION"),
        ):
            if gate_id in checks:
                checks[gate_id].observed = outcome.metrics[metric]
                checks[gate_id].threshold = 0.5 if metric == "power_pool_correlation" else 0.7
        return ConsultantTestReport(
            overall_decision=ProductDecisionStatus.PASS,
            product_decisions={
                request.product_lane: ProductDecision(
                    product_lane=request.product_lane, decision=ProductDecisionStatus.PASS, policy_version="test"
                )
            },
            checks=checks,
        )

    runner._product_report = _report
    scope = Scope.parse_key("USA:D1:TOP3000")
    for cid in ("a", "b", "c"):
        req = SimulationRequest(
            request_id=cid,
            expression=f"rank({cid})",
            product_lane=ProductLane.REGULAR,
            scope=scope,
            settings=SimulationSettingsV2(region=scope.region, delay=scope.delay, universe=scope.universe),
            capability_snapshot_id="test",
            metadata={"run_id": "run"},
        )
        out = SimulationOutcome(
            request_id=cid,
            alpha_id=f"A{cid}",
            status="COMPLETE",
            metrics={
                "fitness": 1.5,
                "sharpe": 2.0,
                "margin": 0.01,
                "drawdown": 0.1,
                "returns": 0.1,
                "is_pass": True,
                "self_correlation": 0.2,
                "prod_correlation": 0.2,
                "power_pool_correlation": 0.2,
            },
            raw={"simulation_key": simulation_key(req)},
        )
        runner.simulations.save_group(SimulationGroup(group_key=cid, requests=[req]))
        runner.simulations.save_outcome(out)
        ProductRouter(candidate_repository=runner.candidates).route(
            request=req, outcome=out, report=runner._product_report(req, out)
        )
        runner.candidates.save_candidate_version(
            candidate_id=cid,
            version_id=f"v{cid}",
            run_id="run",
            expression=req.expression,
            bucket_id=1,
            metadata={"effective_settings_hash": canonical_settings_hash(req.settings)},
        )
        for kind in ("self", "prod"):
            ev = runner.correlations.request(
                candidate_id=cid, alpha_id=out.alpha_id, kind=kind, run_id="run", simulation_request_id=cid
            )
            runner.correlations.save_result(
                request_id=ev["id"], candidate_id=cid, alpha_id=out.alpha_id, kind=kind, correlation=0.2, threshold=0.7
            )

    result = runner._select_portfolio(
        {"run_id": "run", "product_lane": ProductLane.REGULAR, "candidate_ids": ["a", "b", "c"], "candidate_count": 3}
    )
    assert result.selected_candidate_ids == ["a", "c"], (
        f"Transitive single-linkage blocked uncorrelated chain ends: {result.selected_candidate_ids}"
    )
print("OK: final selection enforced pairwise correlation without transitive component chaining")
