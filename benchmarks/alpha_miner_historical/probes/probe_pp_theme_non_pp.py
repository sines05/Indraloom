"""Domain invariant probe: suppress noisy PP theme warnings for non-PP alphas without altering PP scope."""

from datetime import date
import logging
from pathlib import Path
from tempfile import TemporaryDirectory

from alpha_factory.candidates import CandidateRepository
from alpha_factory.data_catalog import CatalogRepository
from alpha_factory.domain import ProductLane, Scope, SimulationSettingsV2
from alpha_factory.evidence import CorrelationEvidenceRepository
from alpha_factory.policies import pp_themes as pp_theme_module
from alpha_factory.policies.pp_themes import PpTheme
from alpha_factory.recordsets import RecordsetRepository
from alpha_factory.simulation import SimulationOutcome, SimulationRepository, SimulationRequest
from alpha_factory.workflows import ConsultantWorkflowRunner, WorkflowRepository
from alpha_factory.workflows import runner as runner_mod

SCOPE = Scope.parse_key("ASI:D1:MINVOL10M")
THEME = PpTheme(
    id="lyvROvy",
    name="ASI/D1 Power Pool Dec'26",
    start=date(2026, 11, 23),
    end=date(2026, 12, 20),
    region="ASI",
    delay=1,
    recommended_datasets=["dsa"],
)


class _ListHandler(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.WARNING)
        self.messages: list[str] = []

    def emit(self, record):
        self.messages.append(record.getMessage())


with TemporaryDirectory() as tmp:
    tmp_path = Path(tmp)
    catalog = CatalogRepository(tmp_path / "catalog.db")
    catalog.upsert_categories([{"id": "cat", "name": "Cat"}])
    catalog.upsert_datasets(SCOPE.key, SCOPE.model_dump(), [{"id": "dsa", "name": "A", "category": {"id": "cat"}}])
    catalog.upsert_fields(
        SCOPE.key,
        SCOPE.model_dump(),
        "dsa",
        [{"id": "field_a", "name": "field_a", "dataset": {"id": "dsa"}, "category": {"id": "cat"}, "type": "MATRIX"}],
    )
    runner = ConsultantWorkflowRunner(
        candidate_repository=CandidateRepository(tmp_path / "candidates.db"),
        simulation_repository=SimulationRepository(tmp_path / "sim.db"),
        catalog_repository=catalog,
        workflow_repository=WorkflowRepository(tmp_path / "workflow.db"),
        correlation_repository=CorrelationEvidenceRepository(tmp_path / "corr.db"),
        recordset_repository=RecordsetRepository(tmp_path / "records.db"),
    )
    runner._pp_themes = [THEME]
    runner.runtime_pins = {**getattr(runner, "runtime_pins", {}), "pp_theme": THEME.pin()}
    orig_today = pp_theme_module.today
    pp_theme_module.today = lambda: date(2026, 11, 29)
    handler = _ListHandler()
    logger_obj = runner_mod.logger
    logger_obj.addHandler(handler)
    try:
        base_checks = [
            {"name": "LOW_SHARPE", "result": "PASS", "value": 1.8, "limit": 1.58},
            {"name": "MATCHES_THEMES", "result": "WARNING", "themes": [{"id": "lyvROvy", "multiplier": 1.0, "name": "ASI/D1 Power Pool Dec`26"}]},
        ]
        non_pp_req = SimulationRequest(
            request_id="r_non_pp",
            product_lane=ProductLane.POWER_POOL,
            expression="rank(field_a)",
            settings=SimulationSettingsV2(region="ASI", delay=1, universe="MINVOL10M"),
            scope=SCOPE,
            capability_snapshot_id="UNKNOWN",
        )
        non_pp_out = SimulationOutcome(
            request_id="r_non_pp",
            status="COMPLETE",
            alpha_id="A_non_pp",
            metrics={"sharpe": 1.8, "fitness": 1.2, "turnover": 0.2, "wq_checks": base_checks, "all_checks": base_checks},
        )
        rep_non_pp = runner._product_report(non_pp_req, non_pp_out)
        non_pp_warnings = [m for m in handler.messages if "does not match selected PP theme" in m]
        assert not non_pp_warnings, f"Noisy PP theme warning emitted for non-PP alpha: {non_pp_warnings}"

        # Out-of-scope structural PP alpha must still warn and retain intact decision output.
        handler.messages.clear()
        pp_checks = [*base_checks, {"name": "POWER_POOL_CORRELATION", "result": "PENDING"}]
        pp_req = SimulationRequest(
            request_id="r_pp",
            product_lane=ProductLane.POWER_POOL,
            expression="rank(field_a)",
            settings=SimulationSettingsV2(region="ASI", delay=1, universe="MINVOL10M"),
            scope=SCOPE,
            capability_snapshot_id="UNKNOWN",
        )
        pp_out = SimulationOutcome(
            request_id="r_pp",
            status="COMPLETE",
            alpha_id="A_pp",
            metrics={"sharpe": 1.8, "fitness": 1.2, "turnover": 0.2, "wq_checks": pp_checks, "all_checks": pp_checks},
        )
        rep_pp = runner._product_report(pp_req, pp_out)
        pp_warnings = [m for m in handler.messages if "does not match selected PP theme" in m]
        assert pp_warnings, "Structural PP alpha lost expected theme mismatch warning"
        assert ProductLane.POWER_POOL in rep_non_pp.product_decisions
        assert ProductLane.POWER_POOL in rep_pp.product_decisions
    finally:
        logger_obj.removeHandler(handler)
        pp_theme_module.today = orig_today
print("OK: non-PP theme warnings suppressed without altering structural PP checks")
