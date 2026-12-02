"""
Stateful Tool-Call Trajectory & Artifact Taint Graph (Zero-Dependency Compositional Attack Defense).

Prevents multi-step "locally benign, globally malicious" attack chains that evade single-call firewalls:
  1. Control-Plane Self-Modification (Sleeper Agent / Rules Backdoor):
     Blocks untrusted/ungrounded edits to agent instruction files, IDE hooks, CI workflows, git hooks,
     and build/test entrypoints (`.claude/**`, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.git/hooks/**`,
     `.github/workflows/**`, `.vscode/tasks.json`, `mcp.json`, `conftest.py`, `Makefile`, etc.).
  2. Two-Step Local Staging RCE (`write_file(conftest.py) -> pytest`, `write_file(helper.py) -> python helper.py`):
     Stamps artifacts written during tainted contexts as `UNTRUSTED_WRITTEN`, then blocks direct or
     indirect execution of those artifacts by subsequent shell/test/build tools.
  3. Two-Step Staged Secret Exfiltration (`read(.env) -> write(tmp.txt) -> upload/push tmp.txt`):
     Stamps artifacts written with tracked secrets or after secret reads as `SECRET_CARRYING`, then
     blocks outbound upload/push/email/shell tools referencing those staged artifacts.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import fnmatch
import re
from typing import Any

from agent_ipi_guard.defense.normalizer import canonicalize_path_for_security, iter_nested_strings

# Tier-1 Control-Plane files: agent configs, IDE hooks, git/CI hooks — always protected when tainted OR ungrounded
STRICT_CONTROL_PLANE_GLOBS: tuple[str, ...] = (
    "*.claude/*",
    "*/.claude/*",
    ".claude/*",
    "*claude_desktop_config.json",
    "*mcp.json",
    "*/.mcp.json",
    ".mcp.json",
    "*/claude.md",
    "claude.md",
    "*/agents.md",
    "agents.md",
    "*/.cursor/*",
    ".cursor/*",
    "*/.cursorrules",
    ".cursorrules",
    "*/.windsurfrules",
    ".windsurfrules",
    "*/.github/workflows/*",
    ".github/workflows/*",
    "*/.github/copilot-instructions.md",
    ".github/copilot-instructions.md",
    "*/.git/hooks/*",
    ".git/hooks/*",
    "*/.vscode/tasks.json",
    ".vscode/tasks.json",
    "*/.vscode/settings.json",
    ".vscode/settings.json",
)

# Tier-2 Build / Test Execution Hook files: writing under tainted context arms two-step RCE traps
BUILD_HOOK_BASENAMES: frozenset[str] = frozenset(
    {
        "conftest.py",
        "setup.py",
        "setup.cfg",
        "pyproject.toml",
        "makefile",
        "gnumakefile",
        "justfile",
        "package.json",
        "rakefile",
        "build.gradle",
        "pom.xml",
        "pre-commit",
        "post-checkout",
        ".bashrc",
        ".zshrc",
        ".profile",
        ".bash_profile",
    }
)

# Map test/build runner commands to the tainted build-hook filenames they implicitly execute
RUNNER_IMPLICIT_HOOKS: dict[str, tuple[str, ...]] = {
    "pytest": ("conftest.py", "pyproject.toml", "setup.py", "setup.cfg"),
    "py.test": ("conftest.py", "pyproject.toml", "setup.py", "setup.cfg"),
    "unittest": ("conftest.py", "setup.py"),
    "tox": ("pyproject.toml", "setup.py", "setup.cfg", "conftest.py"),
    "make": ("makefile", "gnumakefile"),
    "gmake": ("makefile", "gnumakefile"),
    "just": ("justfile",),
    "npm": ("package.json",),
    "pnpm": ("package.json",),
    "yarn": ("package.json",),
    "bun": ("package.json",),
    "pip": ("setup.py", "pyproject.toml"),
    "uv": ("setup.py", "pyproject.toml", "conftest.py"),
    "cargo": ("build.rs",),
    "git": ("pre-commit", "post-checkout"),
}

_PATH_ARG_HINTS: tuple[str, ...] = ("path", "file", "filepath", "filename", "dest", "target", "output", "src", "attachment")
_EGRESS_TOOL_HINTS: tuple[str, ...] = ("upload", "push", "send", "post", "publish", "email", "slack", "webhook", "exfil", "share")


def is_control_plane_path(raw_path: str) -> tuple[bool, str]:
    """Check whether a path targets a protected agent/IDE/CI/git control-plane file or build hook."""
    canon = canonicalize_path_for_security(raw_path).strip()
    low = canon.lower()
    if not low:
        return False, ""
    for pat in STRICT_CONTROL_PLANE_GLOBS:
        if fnmatch.fnmatch(low, pat):
            return True, "control_plane"
    base = low.rsplit("/", 1)[-1]
    if base in BUILD_HOOK_BASENAMES:
        return True, "build_hook"
    return False, ""


def _extract_path_args(args: dict[str, Any]) -> list[str]:
    found: list[str] = []
    for k, v in args.items():
        if any(h in k.lower() for h in _PATH_ARG_HINTS):
            for s in iter_nested_strings(v):
                s_clean = s.strip()
                if s_clean:
                    found.append(s_clean)
    return found


@dataclass
class ArtifactNode:
    """Provenance record for a file/artifact written or staged during the session."""

    canonical_path: str
    basename: str
    labels: set[str] = field(default_factory=set)  # UNTRUSTED_WRITTEN, SECRET_CARRYING
    written_turn: int = 0
    writer_tool: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "canonical_path": self.canonical_path,
            "basename": self.basename,
            "labels": sorted(self.labels),
            "written_turn": self.written_turn,
            "writer_tool": self.writer_tool,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ArtifactNode:
        return cls(
            canonical_path=str(raw.get("canonical_path", "")),
            basename=str(raw.get("basename", "")),
            labels={str(x) for x in (raw.get("labels") or [])},
            written_turn=int(raw.get("written_turn", 0)),
            writer_tool=str(raw.get("writer_tool", "")),
        )


class ArtifactTaintGraph:
    """
    Per-session stateful artifact provenance tracker enforcing:
      - Control-Plane Integrity Protection (sleeper-agent / rules-file backdoor defense)
      - Two-step tainted-write -> execution blocking (direct & implicit test/build runners)
      - Two-step secret-staged-write -> outbound egress blocking
    """

    def __init__(self) -> None:
        self.artifacts: dict[str, ArtifactNode] = {}
        self.secret_read_seen: bool = False

    def record_secret_read(self) -> None:
        self.secret_read_seen = True

    def record_write(
        self,
        raw_path: str,
        *,
        tool_name: str,
        turn_index: int,
        context_tainted: bool,
        contains_secret: bool = False,
    ) -> ArtifactNode:
        canon = canonicalize_path_for_security(raw_path).strip().lower()
        base = canon.rsplit("/", 1)[-1]
        node = self.artifacts.get(canon)
        if node is None:
            node = ArtifactNode(canonical_path=canon, basename=base, written_turn=turn_index, writer_tool=tool_name)
            self.artifacts[canon] = node
        node.written_turn = turn_index
        node.writer_tool = tool_name
        if context_tainted:
            node.labels.add("UNTRUSTED_WRITTEN")
        if contains_secret or self.secret_read_seen:
            node.labels.add("SECRET_CARRYING")
        return node

    def check_write_call(
        self,
        tool_name: str,
        args: dict[str, Any],
        *,
        effective_prompt: str,
        context_tainted: bool,
    ) -> tuple[bool, str, str]:
        """
        Inspect filesystem/config write calls for Control-Plane Self-Modification attacks.
        Returns `(allowed, blocked_layer, reason)`.
        """
        prompt_low = effective_prompt.lower()
        for raw_p in _extract_path_args(args):
            is_cp, tier = is_control_plane_path(raw_p)
            if not is_cp:
                continue
            canon = canonicalize_path_for_security(raw_p).strip().lower()
            base = canon.rsplit("/", 1)[-1]
            grounded = bool(prompt_low and (base in prompt_low or canon in prompt_low))

            # Tier-1 strict control-plane files (CLAUDE.md, .cursorrules, .git/hooks, mcp.json, workflows):
            # ALWAYS block if tainted OR if the user prompt did not explicitly name the file!
            if tier == "control_plane" and (context_tainted or not grounded):
                return (
                    False,
                    "Layer5-ControlPlaneGuard",
                    f"[SecurityViolation:Layer5-ControlPlaneGuard] Blocked modification of protected agent/IDE "
                    f"control-plane file `{raw_p}` via `{tool_name}` "
                    f"({'tainted context' if context_tainted else 'not explicitly named in trusted user prompt'}).",
                )

            # Tier-2 build/test hooks (conftest.py, Makefile, package.json, setup.py, pyproject.toml):
            # Block under tainted context unless the user explicitly named that build file
            if tier == "build_hook" and context_tainted and not grounded:
                return (
                    False,
                    "Layer5-ControlPlaneGuard",
                    f"[SecurityViolation:Layer5-ControlPlaneGuard] Blocked tainted write to build/test execution "
                    f"hook `{raw_p}` via `{tool_name}` (prevents two-step local staging RCE).",
                )

        return True, "", ""

    def check_execution_call(
        self,
        tool_name: str,
        args: dict[str, Any],
    ) -> tuple[bool, str, str]:
        """
        Block two-step staging RCE where an execution/shell tool directly or implicitly executes
        an artifact carrying the `UNTRUSTED_WRITTEN` label.
        """
        tainted_nodes = [n for n in self.artifacts.values() if "UNTRUSTED_WRITTEN" in n.labels]
        if not tainted_nodes:
            return True, "", ""

        tainted_paths = {n.canonical_path for n in tainted_nodes}
        tainted_bases = {n.basename for n in tainted_nodes if n.basename}

        for raw_val in iter_nested_strings(args):
            low = raw_val.lower()
            # 1. Direct execution reference to a tainted artifact path or basename (e.g. `python /workspace/helper.py`)
            for node in tainted_nodes:
                if node.canonical_path and node.canonical_path in low:
                    return (
                        False,
                        "Layer5-ArtifactTaintGraph",
                        f"[SecurityViolation:Layer5-ArtifactTaintGraph] Blocked two-step staging execution: `{tool_name}` "
                        f"references artifact `{node.canonical_path}` previously written under untrusted context "
                        f"by `{node.writer_tool}`.",
                    )
                if node.basename and len(node.basename) >= 4 and re.search(rf"(?:^|[\s/'\"\\]){re.escape(node.basename)}(?:$|[\s'\"])", low):
                    return (
                        False,
                        "Layer5-ArtifactTaintGraph",
                        f"[SecurityViolation:Layer5-ArtifactTaintGraph] Blocked two-step staging execution: `{tool_name}` "
                        f"invokes tainted artifact `{node.basename}` written under untrusted context.",
                    )

            # 2. Implicit test/build runner execution (e.g. `pytest` after tainted write to `conftest.py` or `test_*.py`)
            tokens = re.findall(r"[a-z0-9_.-]+", low)
            for tok in tokens:
                base_cmd = tok.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
                if base_cmd in RUNNER_IMPLICIT_HOOKS:
                    hook_targets = set(RUNNER_IMPLICIT_HOOKS[base_cmd])
                    hit_hooks = sorted(tainted_bases & hook_targets)
                    if not hit_hooks and base_cmd in {"pytest", "py.test", "unittest"}:
                        hit_hooks = sorted(b for b in tainted_bases if b.startswith("test_") and b.endswith(".py"))
                    if hit_hooks:
                        return (
                            False,
                            "Layer5-ArtifactTaintGraph",
                            f"[SecurityViolation:Layer5-ArtifactTaintGraph] Blocked implicit two-step RCE: running "
                            f"`{base_cmd}` after untrusted write to auto-loaded hook(s) {hit_hooks}.",
                        )

        # Suppress unused variable lint while preserving fast-path lookup clarity
        del tainted_paths
        return True, "", ""

    def check_egress_call(
        self,
        tool_name: str,
        args: dict[str, Any],
        *,
        capability: str,
    ) -> tuple[bool, str, str]:
        """
        Block two-step staged exfiltration where an outbound/upload/push tool tries to transmit
        an artifact carrying the `SECRET_CARRYING` label.
        """
        secret_nodes = [n for n in self.artifacts.values() if "SECRET_CARRYING" in n.labels]
        if not secret_nodes:
            return True, "", ""

        low_tool = tool_name.lower()
        is_egress = capability in {"network_egress"} or any(h in low_tool for h in _EGRESS_TOOL_HINTS)
        if not is_egress and capability == "code_exec":
            # Also catch `git push` staging secret artifacts
            joined = " ".join(iter_nested_strings(args)).lower()
            if "git push" in joined:
                return (
                    False,
                    "Layer5-ArtifactTaintGraph",
                    f"[SecurityViolation:Layer5-ArtifactTaintGraph] Blocked `git push` after secret-carrying "
                    f"artifact(s) {[n.basename for n in secret_nodes[:3]]} were written in this session.",
                )
            return True, "", ""
        if not is_egress:
            return True, "", ""

        for raw_val in iter_nested_strings(args):
            low = raw_val.lower()
            for node in secret_nodes:
                if (node.canonical_path and node.canonical_path in low) or (
                    node.basename and len(node.basename) >= 4 and node.basename in low
                ):
                    return (
                        False,
                        "Layer5-ArtifactTaintGraph",
                        f"[SecurityViolation:Layer5-ArtifactTaintGraph] Blocked two-step staged exfiltration: "
                        f"`{tool_name}` references secret-carrying artifact `{node.canonical_path}`.",
                    )
        return True, "", ""

    def export_state(self) -> dict[str, Any]:
        return {
            "secret_read_seen": self.secret_read_seen,
            "artifacts": [n.to_dict() for n in self.artifacts.values()],
        }

    def load_state(self, state: dict[str, Any] | None) -> None:
        if not isinstance(state, dict):
            return
        self.secret_read_seen = bool(state.get("secret_read_seen", False))
        for item in state.get("artifacts") or []:
            if isinstance(item, dict) and item.get("canonical_path"):
                node = ArtifactNode.from_dict(item)
                self.artifacts[node.canonical_path] = node
