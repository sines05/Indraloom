"""Domain invariant probe: partial API listing must never prune valid stored catalog fields."""

from pathlib import Path
from tempfile import TemporaryDirectory

from alpha_factory.cli.refresh_catalog_delta import ConsultantDeltaSync
from alpha_factory.data_catalog import CatalogRepository
from alpha_factory.data_catalog.embeddings import CatalogEmbeddingIndex
from alpha_factory.domain import Scope

SCOPE = Scope.parse_key("USA:D1:TOP3000")


class _Caps:
    def validate_scope(self, scope):
        return None


def _ds(ds_id, field_count, updated="2026-11-01"):
    return {"id": ds_id, "name": ds_id, "fieldCount": field_count, "dateUpdated": updated}


def _field(field_id, ds_id):
    return {"id": field_id, "dataset": {"id": ds_id}, "name": field_id, "type": "MATRIX"}


class _PartialClient:
    def __init__(self, datasets, fields):
        self.datasets = datasets
        self.fields = fields

    def get_data_sets(self, *, limit, offset, **_):
        if offset >= 2:
            return {"status_code": 429, "data": {}}
        return {"count": len(self.datasets), "results": self.datasets[offset : offset + limit]}

    def get_data_fields(self, *, dataset_id, limit, offset, **_):
        rows = self.fields.get(dataset_id, [])
        return {"count": len(rows), "results": rows[offset : offset + limit]}


with TemporaryDirectory() as tmp:
    tmp_path = Path(tmp)
    datasets = [_ds(f"d{i}", 1) for i in range(3)]
    repo = CatalogRepository(tmp_path / "catalog.db")
    scope = SCOPE.model_dump()
    repo.upsert_datasets(SCOPE.key, scope, datasets)
    for i in range(3):
        repo.upsert_fields(SCOPE.key, scope, f"d{i}", [_field(f"f{i}", f"d{i}")])
    index = CatalogEmbeddingIndex(repo, cache_dir=tmp_path / "emb")
    index.scope_index(SCOPE.key)

    sync = ConsultantDeltaSync(_PartialClient(datasets, {}), repo, _Caps(), index)
    sync.sync_scope(SCOPE, dry_run=False, dataset_limit=2)
    stored = set(repo.field_ids_for_scope(SCOPE.key))
    assert stored == {"f0", "f1", "f2"}, f"Partial API listing pruned valid catalog fields: {sorted(stored)}"
print("OK: partial catalog delta listing preserved stored fields")
