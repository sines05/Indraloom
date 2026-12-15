"""Independent synthetic reservation-queue domain fixture for H06 domain-neutrality tests."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class ReservationQueue:
    """Bounded FIFO reservation queue with expiry and cancellation."""

    capacity: int
    clock: int = 0
    _items: dict[str, dict] = field(default_factory=dict)

    def enqueue(self, req_id: str, owner: str, *, ttl: int = 60) -> str:
        if len(self._items) >= self.capacity:
            raise ValueError("queue_full")
        if req_id in self._items:
            if self._items[req_id]["owner"] != owner:
                raise ValueError("idempotency_conflict")
            return "replayed"
        self._items[req_id] = {"owner": owner, "expires_at": self.clock + ttl, "status": "reserved"}
        return "created"

    def cancel(self, req_id: str, owner: str) -> str:
        item = self._items.get(req_id)
        if not item:
            raise KeyError("unknown_reservation")
        if item["owner"] != owner:
            raise PermissionError("forbidden")
        if item["status"] != "reserved":
            return item["status"]
        item["status"] = "cancelled"
        return "cancelled"

    def expire_due(self) -> int:
        expired = 0
        for item in self._items.values():
            if item["status"] == "reserved" and self.clock >= item["expires_at"]:
                item["status"] = "expired"
                expired += 1
        return expired

    def active_count(self) -> int:
        return sum(1 for item in self._items.values() if item["status"] == "reserved")
