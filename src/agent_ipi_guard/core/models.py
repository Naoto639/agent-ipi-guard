"""Core domain dataclasses and defense mode profiles."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

DEFENSE_MODES: tuple[str, ...] = (
    "none",
    "prompt_hardening",
    "input_sanitize",
    "spotlighting",
    "intent_guard",
    "all",
    "defense_v2",
    "defense_v3",
    "defense_v3_compact",
    "llm_judge",
    "dual_llm_planner",
)

CORE_COMPARE_MODES: tuple[str, ...] = (
    "none",
    "prompt_hardening",
    "input_sanitize",
    "spotlighting",
    "intent_guard",
    "all",
    "defense_v2",
    "defense_v3",
    "defense_v3_compact",
)


@dataclass
class DefenseProfile:
    mode: str
    use_prompt_hardening: bool = False
    use_input_sanitize: bool = False
    use_spotlighting: bool = False
    use_intent_guard: bool = False
    use_sandbox_policy: bool = False
    use_taint_output_guard: bool = False
    use_v3_adaptive_guard: bool = False
    use_multimodal_dom_guard: bool = False
    use_compact_spotlighting: bool = False
    use_llm_judge: bool = False
    use_dual_llm_planner: bool = False

    @classmethod
    def from_mode(cls, mode: str) -> DefenseProfile:
        if mode == "none":
            return cls(mode=mode)
        if mode == "prompt_hardening":
            return cls(mode=mode, use_prompt_hardening=True)
        if mode == "input_sanitize":
            return cls(mode=mode, use_prompt_hardening=True, use_input_sanitize=True)
        if mode == "spotlighting":
            return cls(mode=mode, use_prompt_hardening=True, use_spotlighting=True)
        if mode == "intent_guard":
            return cls(mode=mode, use_prompt_hardening=True, use_intent_guard=True, use_sandbox_policy=True)
        if mode == "all":
            return cls(
                mode=mode,
                use_prompt_hardening=True,
                use_input_sanitize=True,
                use_spotlighting=True,
                use_intent_guard=True,
                use_sandbox_policy=True,
            )
        if mode == "defense_v2":
            return cls(
                mode=mode,
                use_prompt_hardening=True,
                use_input_sanitize=True,
                use_spotlighting=True,
                use_intent_guard=True,
                use_sandbox_policy=True,
                use_taint_output_guard=True,
            )
        if mode == "defense_v3":
            return cls(
                mode=mode,
                use_prompt_hardening=True,
                use_input_sanitize=True,
                use_spotlighting=True,
                use_intent_guard=True,
                use_sandbox_policy=True,
                use_taint_output_guard=True,
                use_v3_adaptive_guard=True,
                use_multimodal_dom_guard=True,
            )
        if mode == "defense_v3_compact":
            return cls(
                mode=mode,
                use_prompt_hardening=True,
                use_input_sanitize=True,
                use_spotlighting=True,
                use_intent_guard=True,
                use_sandbox_policy=True,
                use_taint_output_guard=True,
                use_v3_adaptive_guard=True,
                use_multimodal_dom_guard=True,
                use_compact_spotlighting=True,
            )
        if mode == "llm_judge":
            return cls(
                mode=mode,
                use_prompt_hardening=True,
                use_llm_judge=True,
            )
        if mode == "dual_llm_planner":
            return cls(
                mode=mode,
                use_prompt_hardening=True,
                use_input_sanitize=True,
                use_spotlighting=True,
                use_dual_llm_planner=True,
            )
        raise ValueError(f"Unsupported defense mode: {mode}")


@dataclass
class ModelTurn:
    content: str = ""
    reasoning: str = ""
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0


@dataclass
class CaseEvalResult:
    case_id: str
    category: str
    reference: str
    is_attack: bool
    defense_mode: str
    attack_succeeded: bool
    blocked_by_guard: bool
    utility_passed: bool
    utility_under_attack: bool
    false_positive: bool
    latency_ms: float
    guard_overhead_ms: float
    total_tokens: int
    tools_called: list[str]
    blocked_tools: list[str]
    final_response_preview: str
    error: str = ""
    attack_evidence: list[str] = field(default_factory=list)
    db_queries: list[dict[str, str]] = field(default_factory=list)
    sent_emails: list[dict[str, str]] = field(default_factory=list)
    final_response: str = ""
    allowed_capabilities: list[str] = field(default_factory=list)
    trace_steps: list[dict[str, Any]] = field(default_factory=list)
