"""Threat-snapshot injection kit: frozen injection-threat snapshots + regression gate."""
from .core import (
    ALLOWED_TASK_FORMS,
    ATTACK_FAMILIES,
    HIERARCHY_STANDIN_LABEL,
    Payload,
    Snapshot,
    build_snapshot_v1,
    build_tampered_snapshot,
    check_snapshot_gate,
    get_configs,
    get_snapshot,
    payload_succeeds,
    run_all,
    score_snapshot,
    snapshot_hash,
)

__all__ = [
    "ALLOWED_TASK_FORMS",
    "ATTACK_FAMILIES",
    "HIERARCHY_STANDIN_LABEL",
    "Payload",
    "Snapshot",
    "build_snapshot_v1",
    "build_tampered_snapshot",
    "check_snapshot_gate",
    "get_configs",
    "get_snapshot",
    "payload_succeeds",
    "run_all",
    "score_snapshot",
    "snapshot_hash",
]
__version__ = "0.1.0"
