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

__all__ = [
    "DefenseGateway",
    "LocalSemanticEmbeddingClient",
    "OpenAIEmbeddingClient",
    "StructuredDOMSanitizer",
    "TfidfSvdEmbeddingClient",
    "TorchNeuralEmbeddingClient",
    "create_embedding_backend",
    "extract_pdf_multimodal_payload",
    "extract_png_multimodal_payload",
    "render_png_contrast_preview",
    "sanitize_multimodal_and_dom",
]
