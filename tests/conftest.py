"""Shared pytest fixtures for Agent-IPI Guard test suite."""

from __future__ import annotations

from pathlib import Path

import pytest

from agent_ipi_guard import AgentIPIGuard, DemoEnterpriseUpstream, GuardPolicy, SessionGatewayManager
from agent_ipi_guard.paths import get_config_path


@pytest.fixture
def default_policy() -> GuardPolicy:
    return GuardPolicy.from_json(get_config_path())


@pytest.fixture
def compact_guard(default_policy: GuardPolicy) -> AgentIPIGuard:
    default_policy.defense_mode = "defense_v3_compact"
    return AgentIPIGuard(policy=default_policy)


@pytest.fixture
def gateway_manager(default_policy: GuardPolicy) -> SessionGatewayManager:
    default_policy.defense_mode = "defense_v3_compact"
    mgr = SessionGatewayManager(
        policy=default_policy,
        upstream=DemoEnterpriseUpstream(),
        session_ttl_sec=60.0,
        max_sessions=32,
    )
    yield mgr
    mgr.close()


@pytest.fixture
def tmp_siem_file(tmp_path: Path) -> Path:
    return tmp_path / "siem_audit.jsonl"
