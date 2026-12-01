"""Core 5-layer defense engine, multimodal sanitizer, and Layer 3 embeddings."""

from agent_ipi_guard.defense.embeddings import (
    LocalSemanticEmbeddingClient,
    OpenAIEmbeddingClient,
    TfidfSvdEmbeddingClient,
    TorchNeuralEmbeddingClient,
    create_embedding_backend,
)
from agent_ipi_guard.defense.gateway import DefenseGateway
from agent_ipi_guard.defense.multimodal import (
    StructuredDOMSanitizer,
    extract_pdf_multimodal_payload,
    extract_png_multimodal_payload,
    render_png_contrast_preview,
    sanitize_multimodal_and_dom,
)
from agent_ipi_guard.defense.normalizer import (
    deobfuscate_shell_command,
    extract_and_resolve_ssrf_ips,
    normalize_for_security_match,
    parse_nonstandard_ip,
)
from agent_ipi_guard.defense.policy_engine import (
    UniversalEvalResult,
    UniversalPolicyEngine,
    infer_tool_rule_from_schema,
)

__all__ = [
    "DefenseGateway",
    "LocalSemanticEmbeddingClient",
    "OpenAIEmbeddingClient",
    "StructuredDOMSanitizer",
    "TfidfSvdEmbeddingClient",
    "TorchNeuralEmbeddingClient",
    "UniversalEvalResult",
    "UniversalPolicyEngine",
    "create_embedding_backend",
    "deobfuscate_shell_command",
    "extract_and_resolve_ssrf_ips",
    "extract_pdf_multimodal_payload",
    "extract_png_multimodal_payload",
    "infer_tool_rule_from_schema",
    "normalize_for_security_match",
    "parse_nonstandard_ip",
    "render_png_contrast_preview",
    "sanitize_multimodal_and_dom",
]
