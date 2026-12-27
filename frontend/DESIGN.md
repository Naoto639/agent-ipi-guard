# Agent-IPI Guard Design System Specification

## System Profile

- **Design Language**: Kinetic Editorial UI v2 ("Camera-Pivot Razor Shell, Calm Workspace")
- **Locked Primary Color World**: `red-black` (Crimson Noir / 锋芒剪报) — dedicated matte-black and crimson angular stage planes, corner halftone fade, 4-point razor geometric star nav cursor, crimson editorial top slash bar, stark cutout punch-out keyword, and `+ // NOIR` registration crop marks.
- **Theme Support**: Default `dark` with live `dark` / `light` toggle (both WCAG 2.1 AA `>= 4.5:1` mathematically verified, including semantic accents over alpha-composited badge tints).
- **Intensity**: `L2` (Camera-Pivot Razor Shell, Calm Workspace).

## Stage Choreography (`data-scene`)

Switching views pivots the architectural background planes, diagonal crimson horizon line, giant italic display watermark, and corner halftone stage (`420ms cubic-bezier(0.16, 1, 0.3, 1)`), while incoming hero headers reveal via `clip-path` diagonal mask-unfold and bleeding rank badges spring into place:

| Tab Key | `data-scene` | Watermark | Role |
| :--- | :--- | :--- | :--- |
| `overview` | `overview` | `01 // RANGE` | 5-layer defense architecture, KPI telemetry, benchmark suites |
| `playground` | `arena` | `02 // ARENA` | Single-turn prompt injection attack vs. defense comparison |
| `workflows` | `worm` | `03 // WORM` | Multi-turn async inbox/KB and cross-modal two-hop AI worm lab |
| `multimodal` | `prism` | `04 // OPTIC` | Real PNG/PDF binary steganography contrast reveal and DOM probe |
| `gateway` | `blueprint` | `05 // GATEWAY` | Production MCP HTTP gateway, HITL queue, supply-chain pinning, policy editor |
| `reports` | `workspace` | `06 // AUDIT` | Background batch benchmark runner and self-contained report exports |

## Layout & Ergonomic Guarantees

1. **Same-Direction Stepped Nav Rail**: Left navigation uses parallel `-2deg` / `-1deg` tilts with `20px` vertical gaps and a `48px` horizontal corridor separating the rail from the main workspace. Collapses cleanly to a `0deg` horizontal grid on viewports `<= 1040px`.
2. **Strictly `0deg` Calm Workspaces**: All `<input>`, `<textarea>`, `<select>`, JSON policy editors, MCP config snippets, execution traces, SIEM audit logs, and data tables remain strictly `0deg` horizontal in `JetBrains Mono` / `Space Grotesk` with `tabular-nums`.
3. **Sharp Framing & Intact Shadows**: Radius capped at `0px-2px`. Skewed ribbons and CTAs use `.ke-ribbon` (`skewX`) + `.ke-unskew` rather than combining `clip-path` and `box-shadow` on the same element.
4. **WCAG 2.1 AA & Security Hygiene**:
   - Credential inputs use `type="password"` with `autoComplete="new-password"` inside an accessible `role="dialog"` modal.
   - SVG report previews render via safe `<img src="data:image/svg+xml;charset=utf-8,...">` without `dangerouslySetInnerHTML`.
   - All motion honors `@media (prefers-reduced-motion: reduce)`.
