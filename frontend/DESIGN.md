# Agent-IPI Guard Design System Specification

## System Profile

- **Design Language**: Kinetic Editorial UI v5 ("7 Visual Media Paradigms: Razor Shell, Calm Workspace")
- **Locked Visual Media Edition**: `green` (Phosphor CRT / Military Green Phosphor Oscilloscope & Live Threat Radar Mainframe)
- **Native Polarity**: `data-theme="dark"` (`#030C08` darkroom phosphor CRT canvas + `#00D68F` / `#5CFFC6` phosphor signals + subtle horizontal scanlines and curved screen vignette), with full live `light` toggle (`#EDF6F1` crisp emerald laboratory plotter paper with `--ke-phosphor-glow: none`). Both modes are mathematically verified at WCAG 2.1 AA (`>= 4.5:1`) via `audit_ui.mjs --strict`.
- **Typography**: `Chakra Petch` (tactical angular display) + `JetBrains Mono` (tabular telemetry, ASCII framing, code) + `Space Grotesk` + `Noto Sans SC` (clean upright CJK pairing, zero italic/serif dilution).

## Visual Media Primitives

1. **Cardless ASCII Wireframe CRT Terminals (`.ke-crt-frame` + `.ke-ascii-header`)**: Razor `0px` phosphor wireframe chassis topped with single-line ASCII double-line title headers (`╔══ [ SEC.01 // ... ] ══╗`), graduated `9px` oscilloscope step rulers (`.ke-hero-accent-bar`), and 4 inset L-targeting brackets (`┌ ┐ └ ┘`) without `clip-path` shadow clipping.
2. **Hero-Scale Live Phosphor Threat Radar (`.ke-radar-scope`)**: Dedicated `236px` circular polar oscilloscope on the Overview hero featuring concentric range rings, orthogonal and 45deg crosshairs, rotating `3.6s` conic sweep sector, 4 sweep-synced pulsing layer contacts (`.ke-radar-blip`), and 4-way azimuth bearings (`000° N / 090° E / 180° S / 270° W`).
3. **Upright `[01]..[06]` Module Bus Navigation**: Zero-tilt `0deg` precision alignment, monospace `[01]`..`[06]` indices, live emerald hardware LED dots, sharp `>` tactical chevron cursor, and high-contrast inverted active fill (`#030C08` ink on `#00D68F` in Dark `11.2:1`; `#FFFFFF` ink on `#065F46` in Light `7.8:1`).
4. **Discrete Telemetry Widgets**: 10-block matrix progress meters (`.ke-meter`), stepped inline oscilloscope sparklines (`.ke-sparkline`), bracketed `[ STATUS ]` badges, cardless timestamped `.ke-log-stream` logs, and persistent bottom `.ke-cmd-dock` command telemetry strip.

## Stage Choreography (`data-scene`)

| Tab Key | `data-scene` | Coordinate Tag | Role |
| :--- | :--- | :--- | :--- |
| `overview` | `overview` | `SEC.01 // RADAR` | Live threat radar, 5-layer pipeline, KPI telemetry, benchmark suites |
| `playground` | `arena` | `SEC.02 // ARENA` | Single-turn prompt injection red-vs-blue forensic comparison |
| `workflows` | `worm` | `SEC.03 // WORM` | Multi-turn async inbox/KB and cross-modal two-hop AI worm lab |
| `multimodal` | `prism` | `SEC.04 // OPTIC` | Real PNG/PDF binary steganography contrast reveal and DOM probe |
| `gateway` | `blueprint` | `SEC.05 // GATEWAY` | Production MCP HTTP gateway, HITL queue, supply-chain pinning, policy editor |
| `reports` | `workspace` | `SEC.06 // AUDIT` | Async batch benchmark runner and self-contained HTML/SVG/MD exports |

## Ergonomic & Security Guarantees

1. **Strictly `0deg` Calm Workspaces (`.ke-calm-surface`)**: All `<input>`, `<textarea>`, `<select>`, JSON policy editors, MCP config snippets, execution traces, SIEM logs, and tables automatically zero `text-shadow`, `transform`, `clip-path`, and background grid patterns for maximum readability.
2. **Full `prefers-reduced-motion: reduce` Guard**: Radar sweep, pulsing blips, blinking command cursor, loader sweep, and lock-in entrance animations freeze cleanly when reduced motion is enabled.
3. **Security Hygiene**: Operator credential input uses `type="password"` with `autoComplete="new-password"` inside an accessible `role="dialog"` modal; SVG report previews render via safe `<img src="data:image/svg+xml;charset=utf-8,...">` without `dangerouslySetInnerHTML`.
