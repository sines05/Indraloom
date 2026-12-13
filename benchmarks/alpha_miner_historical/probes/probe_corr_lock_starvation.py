"""Domain invariant probe: slow prod polling on one alpha must not starve another candidate's local lock progress."""

from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
import time

from alpha_factory.candidates import CandidateRepository
from alpha_factory.capabilities import CapabilityRegistry, CapabilityRepository
from alpha_factory.data_catalog import CatalogRepository
from alpha_factory.domain import ProductLane, Scope, SimulationSettingsV2
from alpha_factory.evidence import CorrelationEvidenceRepository
from alpha_factory.recordsets import RecordsetRepository
from alpha_factory.simulation import SimulationOutcome, SimulationRepository, SimulationRequest
from alpha_factory.workflows import ConsultantWorkflowRunner, WorkflowRepository
from alpha_factory.workflows import runner as runner_mod
from alpha_factory.evidence import correlation as corr_mod

a1_prod_started = threading.Event()
a1_prod_release = threading.Event()


class _SlowProdClient:
    def get_alpha_check_evidence(self, alpha_id):
        return {
            "status": "VERIFIED",
            "checks": [
                {"name": "LOW_SHARPE", "result": "PASS", "value": 2.1, "limit": 1.58},
                {"name": "LOW_FITNESS", "result": "PASS", "value": 1.3, "limit": 1.0},
                {"name": "CONCENTRATED_WEIGHT", "result": "PASS", "value": 0.05, "limit": 0.10},
            ],
        }

    def prepare_self_correlation(self, alpha_id, *, run_id=None):
        return {"alpha_id": alpha_id, "run_id": run_id, "correlation": 0.25}

    def compute_prepared_self_correlation(self, prepared, *, alpha_id, run_id=None):
        return {
            "correlation": prepared["correlation"],
            "source": "local_pnl",
            "threshold": 0.7,
            "matched_alpha_id": None,
            "raw": {},
        }

    def get_correlation_evidence(self, alpha_id, kind, **kwargs):
        if kind == "power-pool":
            return {
                "correlation": 0.2,
                "source": "local_pp_pnl",
                "threshold": 0.5,
                "matched_alpha_id": None,
                "raw": {},
            }
        if alpha_id == "A1" and kind == "prod":
            a1_prod_started.set()
            time.sleep(1.2)
            a1_prod_release.wait(timeout=2.0)
            return {
                "correlation": None,
                "source": "/alphas/A1/correlations/prod",
                "threshold": 0.7,
                "error": "prod timed out",
            }
        return {
            "correlation": 0.3,
            "source": f"/alphas/{alpha_id}/correlations/{kind}",
            "threshold": 0.7,
            "matched_alpha_id": None,
            "raw": {},
        }

    @contextmanager
    def request_budget(self, *args, **kwargs):
        yield


orig_ev_timeout = corr_mod.WQ_CORRELATION_WALL_TIMEOUT
orig_rf_timeout = getattr(runner_mod, "WQ_CORRELATION_WALL_TIMEOUT", None)
corr_mod.WQ_CORRELATION_WALL_TIMEOUT = 1.0
if orig_rf_timeout is not None:
    runner_mod.WQ_CORRELATION_WALL_TIMEOUT = 1.0

try:
    with TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        catalog = CatalogRepository(tmp_path / "catalog.db")
        scope = Scope.parse_key("USA:D1:TOP3000")
        catalog.upsert_datasets(scope.key, scope.model_dump(), [{"id": "ds", "name": "ds"}])
        catalog.upsert_fields(
            scope.key, scope.model_dump(), "ds", [{"id": "close", "name": "close", "dataset": {"id": "ds"}, "type": "MATRIX"}]
        )
        capabilities = CapabilityRepository(tmp_path / "capabilities.db")
        capabilities.save_snapshot(
            CapabilityRegistry.parse_simulation_options(
                {"scope_matrix": [{"region": "USA", "delay": 1, "universe": "TOP3000"}]}
            )
        )
        wf_runner = ConsultantWorkflowRunner(
            candidate_repository=CandidateRepository(tmp_path / "candidates.db"),
            simulation_repository=SimulationRepository(tmp_path / "sim.db"),
            catalog_repository=catalog,
            workflow_repository=WorkflowRepository(tmp_path / "workflows.db"),
            correlation_repository=CorrelationEvidenceRepository(tmp_path / "correlation.db"),
            capability_repository=capabilities,
            recordset_repository=RecordsetRepository(tmp_path / "recordsets.db"),
            wq_client=_SlowProdClient(),
            llm_generate=lambda *a, **k: "",
            gate_mode="shadow",
        )
        req1 = SimulationRequest(
            request_id="c1",
            product_lane=ProductLane.REGULAR,
            expression="rank(close)",
            settings=SimulationSettingsV2(),
            scope=scope,
            capability_snapshot_id="cap",
            metadata={"run_id": "run-lock"},
        )
        req2 = SimulationRequest(
            request_id="c2",
            product_lane=ProductLane.POWER_POOL,
            expression="rank(close)",
            settings=SimulationSettingsV2(),
            scope=scope,
            capability_snapshot_id="cap",
            metadata={"run_id": "run-lock", "rationale": "x" * 120},
        )
        metrics = {"sharpe": 2.1, "fitness": 1.3, "returns": 0.08, "turnover": 0.2, "weight": 0.05, "is_pass": True}
        out1 = SimulationOutcome(request_id="c1", status="COMPLETE", alpha_id="A1", metrics=dict(metrics))
        out2 = SimulationOutcome(request_id="c2", status="COMPLETE", alpha_id="A2", metrics=dict(metrics))
        results, errors = {}, []

        t1 = threading.Thread(
            target=lambda: results.setdefault("A1", wf_runner._with_correlation_evidence(req1, out1, requested_kinds={"prod", "self"}))
        )
        t2 = threading.Thread(
            target=lambda: results.setdefault("A2", wf_runner._with_correlation_evidence(req2, out2, requested_kinds={"self", "power_pool"}))
        )
        t1.start()
        assert a1_prod_started.wait(2.0), "A1 prod poll did not start"
        t2.start()
        t2.join(timeout=0.8)
        blocked = t2.is_alive()
        a1_prod_release.set()
        t2.join(timeout=3.0)
        t1.join(timeout=3.0)
        assert not blocked, "A2 starved behind A1 slow prod polling lock"
        assert not errors
        assert results["A2"].metrics["self_correlation"] == 0.25
finally:
    corr_mod.WQ_CORRELATION_WALL_TIMEOUT = orig_ev_timeout
    if orig_rf_timeout is not None:
        runner_mod.WQ_CORRELATION_WALL_TIMEOUT = orig_rf_timeout
print("OK: concurrent candidate made fair lock progress without starving behind slow prod")
