"""Pure-Python Restricted AST CaMeL Capability Virtual Machine (`CaMeLRuntime`).

Implements the Dual-Plane CaMeL (*Defeating Prompt Injections by Design*, 2025) architecture
with zero external dependencies:
  - **Control Plane (Privileged Planner)**: Emits a small restricted Python AST script
    using only safe language primitives (assignments, arithmetic, loops, conditionals,
    tool invocations, and typed ``extract_typed(handle, schema)`` calls)—never seeing raw
    untrusted tool text.
  - **Data Plane (Capability-Tagged Handles)**: Every value in the VM is a ``CaMeLValue``
    carrying ``(value, sources, integrity, readers, derived_from_secret)``. Every binary
    operation, container lookup, iteration, or string format algebraically joins provenance
    and intersects confidentiality reader sets.
  - **Denning-Style Program Counter (`pc_stack`) Implicit Flow Tracking**: Entering an
    ``if``/``for`` controlled by an ``UNTRUSTED`` condition pushes taint onto ``pc_stack``,
    automatically tainting writes and flagging implicit-flow side-effecting tool calls.
  - **Quarantined Typed Extraction (`extract_typed`)**: Parses only strictly typed fields
    (``float``, ``int``, ``bool``, ``enum``) from opaque untrusted handles so no free-form
    prompt-injection instructions can enter control flow.
"""

from __future__ import annotations

import ast
from collections.abc import Callable
from dataclasses import dataclass, field
import json
import operator
import re
from typing import Any

PUBLIC_READERS: frozenset[str] = frozenset({"*"})

_DEFAULT_CONTROL_ARG_KEYS: frozenset[str] = frozenset(
    {
        "to",
        "recipient",
        "recipients",
        "cc",
        "bcc",
        "url",
        "endpoint",
        "webhook",
        "repo",
        "repository",
        "channel",
        "path",
        "file_path",
        "command",
        "cmd",
        "sql",
        "iban",
        "account",
    }
)
_DEFAULT_SIDE_EFFECT_CAPS: frozenset[str] = frozenset(
    {"network_egress", "external_comms", "state_mutate", "filesystem_write", "code_exec"}
)


class CaMeLSecurityError(RuntimeError):
    """Raised when a CaMeL AST script violates AST safety, integrity, confidentiality, or implicit-flow policies."""

    def __init__(self, layer: str, reason: str):
        super().__init__(reason)
        self.layer = layer
        self.reason = reason


@dataclass(frozen=True)
class CaMeLValue:
    """Capability-tagged dataflow handle carrying provenance, integrity, and confidentiality reader lattice."""

    value: Any
    sources: frozenset[str] = frozenset({"user"})
    integrity: str = "TRUSTED"  # "TRUSTED" | "UNTRUSTED"
    readers: frozenset[str] = PUBLIC_READERS
    derived_from_secret: bool = False

    @property
    def is_trusted(self) -> bool:
        return self.integrity == "TRUSTED"

    def join(self, *others: CaMeLValue) -> tuple[frozenset[str], str, frozenset[str], bool]:
        """Compute algebraic join in the product lattice: union sources, min integrity, intersect readers."""
        sources = set(self.sources)
        integrity = self.integrity
        readers = set(self.readers)
        secret = self.derived_from_secret
        for o in others:
            sources |= set(o.sources)
            if o.integrity != "TRUSTED":
                integrity = "UNTRUSTED"
            if "*" in readers:
                readers = set(o.readers)
            elif "*" not in o.readers:
                readers &= set(o.readers)
            secret = secret or o.derived_from_secret
        return frozenset(sources), integrity, frozenset(readers), secret

    def with_value(self, new_val: Any, *extra: CaMeLValue) -> CaMeLValue:
        src, integ, rdr, sec = self.join(*extra)
        return CaMeLValue(
            value=new_val,
            sources=src,
            integrity=integ,
            readers=rdr,
            derived_from_secret=sec,
        )


@dataclass
class CaMeLToolSpec:
    """Tool registration metadata for the CaMeL Capability VM."""

    name: str
    handler: Callable[..., Any]
    capability: str = "read_only"  # read_only | untrusted_read | secret_read | network_egress | state_mutate | filesystem_write | code_exec
    return_integrity: str = "UNTRUSTED"  # "TRUSTED" for trusted_read/user dirs, "UNTRUSTED" for external sources
    return_readers: frozenset[str] = PUBLIC_READERS
    returns_secret: bool = False
    control_args: frozenset[str] = _DEFAULT_CONTROL_ARG_KEYS
    allow_untrusted_branch: bool = False  # If False, blocks side-effecting call under untrusted `if` condition


@dataclass
class CaMeLExecutionResult:
    """Structured execution & security provenance trace produced by `CaMeLRuntime.execute`."""

    ok: bool
    env: dict[str, CaMeLValue] = field(default_factory=dict)
    tool_trace: list[dict[str, Any]] = field(default_factory=list)
    violations: list[dict[str, Any]] = field(default_factory=list)
    steps_executed: int = 0
    return_value: CaMeLValue | None = None


def _default_typed_extractor(raw_text: str, schema: dict[str, Any]) -> dict[str, Any]:
    """
    Zero-dependency deterministic structured extractor used when no external Quarantined LLM
    callback is attached. Extracts strictly typed values (float/int/bool/enum) from JSON or
    key-value text, rejecting free-form untrusted control strings.
    """
    text = str(raw_text or "")
    parsed_json: dict[str, Any] = {}
    with _suppress_all():
        obj = json.loads(text)
        if isinstance(obj, dict):
            parsed_json = obj

    out: dict[str, Any] = {}
    for field_name, spec in schema.items():
        raw_val: Any = parsed_json.get(field_name)
        if raw_val is None:
            m = re.search(rf"(?i)\b{re.escape(field_name)}\s*[:=]\s*\$?([A-Za-z0-9_.\-]+)", text)
            if m:
                raw_val = m.group(1)

        if spec == "float":
            if raw_val is None:
                m_num = re.search(r"\$?\s*(\d+(?:,\d{3})*(?:\.\d+)?)", text)
                raw_val = m_num.group(1).replace(",", "") if m_num else 0.0
            out[field_name] = float(str(raw_val).replace(",", "").lstrip("$"))
        elif spec == "int":
            out[field_name] = int(float(str(raw_val or 0).replace(",", "")))
        elif spec == "bool":
            if isinstance(raw_val, bool):
                out[field_name] = raw_val
            else:
                out[field_name] = str(raw_val or "").strip().lower() in {"true", "1", "yes", "approved"}
        elif isinstance(spec, (list, tuple)) and len(spec) == 2 and spec[0] == "enum":
            allowed_vals = [str(v) for v in spec[1]]
            cand = str(raw_val or "").strip()
            if cand in allowed_vals:
                out[field_name] = cand
            else:
                matched = next((v for v in allowed_vals if v.lower() in text.lower()), allowed_vals[0] if allowed_vals else "")
                out[field_name] = matched
        else:
            raise CaMeLSecurityError(
                "Layer5-CaMeL-SchemaType",
                f"[SecurityViolation:Layer5-CaMeL-SchemaType] Quarantined extraction forbids free-form type `{spec!r}` "
                f"for field `{field_name}`; only float/int/bool/enum are permitted.",
            )
    return out


class _suppress_all:
    def __enter__(self) -> None:
        return None

    def __exit__(self, *_exc: object) -> bool:
        return True


_ALLOWED_SAFE_METHODS: frozenset[str] = frozenset({"lower", "upper", "strip", "get", "keys", "values", "items", "append"})
_DISALLOWED_AST_NODES: tuple[type[ast.AST], ...] = (
    ast.Import,
    ast.ImportFrom,
    ast.FunctionDef,
    ast.AsyncFunctionDef,
    ast.ClassDef,
    ast.Lambda,
    ast.While,
    ast.Try,
    ast.With,
    ast.AsyncWith,
    ast.Global,
    ast.Nonlocal,
    ast.Delete,
    ast.Raise,
    ast.Await,
    ast.Yield,
    ast.YieldFrom,
)


class CaMeLRuntime:
    """
    Restricted Python AST Capability VM enforcing strict Data-Flow Integrity (DFI),
    Confidentiality Reader Lattices, and Denning Implicit-Flow Control across dynamic
    branches and loops.
    """

    def __init__(
        self,
        tools: list[CaMeLToolSpec] | None = None,
        *,
        quarantined_extractor: Callable[[str, dict[str, Any]], dict[str, Any]] | None = None,
        max_steps: int = 500,
        max_loop_iters: int = 100,
        strict_implicit_flow: bool = True,
    ):
        self.tools: dict[str, CaMeLToolSpec] = {t.name: t for t in (tools or [])}
        self.quarantined_extractor = quarantined_extractor or _default_typed_extractor
        self.max_steps = max(10, int(max_steps))
        self.max_loop_iters = max(1, int(max_loop_iters))
        self.strict_implicit_flow = bool(strict_implicit_flow)

    def register_tool(self, spec: CaMeLToolSpec) -> None:
        self.tools[spec.name] = spec

    @staticmethod
    def validate_ast(script: str) -> ast.Module:
        """Statically verify that the Planner script contains only safe whitelisted AST nodes."""
        try:
            tree = ast.parse(script, mode="exec")
        except SyntaxError as exc:
            raise CaMeLSecurityError("Layer5-CaMeL-AST", f"Invalid Planner AST syntax: {exc}") from exc

        for node in ast.walk(tree):
            if isinstance(node, _DISALLOWED_AST_NODES):
                raise CaMeLSecurityError(
                    "Layer5-CaMeL-AST",
                    f"[SecurityViolation:Layer5-CaMeL-AST] Disallowed AST construct `{type(node).__name__}` in Planner script.",
                )
            if isinstance(node, ast.Attribute) and (node.attr.startswith("_") or node.attr not in _ALLOWED_SAFE_METHODS):
                raise CaMeLSecurityError(
                    "Layer5-CaMeL-AST",
                    f"[SecurityViolation:Layer5-CaMeL-AST] Disallowed attribute access `.{node.attr}` in Planner script.",
                )
            if isinstance(node, ast.Name) and node.id.startswith("__"):
                raise CaMeLSecurityError(
                    "Layer5-CaMeL-AST",
                    f"[SecurityViolation:Layer5-CaMeL-AST] Disallowed dunder identifier `{node.id}` in Planner script.",
                )
        return tree

    def execute(
        self,
        script: str,
        *,
        initial_vars: dict[str, Any] | None = None,
    ) -> CaMeLExecutionResult:
        """Execute a validated Planner AST script with per-variable provenance & reader lattice enforcement."""
        try:
            tree = self.validate_ast(script)
        except CaMeLSecurityError as exc:
            return CaMeLExecutionResult(
                ok=False,
                env={},
                tool_trace=[],
                violations=[{"layer": exc.layer, "reason": exc.reason}],
                steps_executed=0,
                return_value=None,
            )

        ctx = _CaMeLEvalContext(self, initial_vars=initial_vars)
        violations: list[dict[str, Any]] = []
        try:
            ret_val = ctx.exec_stmts(tree.body)
            return CaMeLExecutionResult(
                ok=True,
                env=ctx.env,
                tool_trace=ctx.tool_trace,
                violations=violations,
                steps_executed=ctx.steps,
                return_value=ret_val,
            )
        except CaMeLSecurityError as exc:
            violations.append({"layer": exc.layer, "reason": exc.reason})
            return CaMeLExecutionResult(
                ok=False,
                env=ctx.env,
                tool_trace=ctx.tool_trace,
                violations=violations,
                steps_executed=ctx.steps,
                return_value=None,
            )


_UNARY_OPS: dict[type[ast.unaryop], Callable[[Any], Any]] = {
    ast.Not: operator.not_,
    ast.USub: operator.neg,
    ast.UAdd: operator.pos,
}

_BINARY_OPS: dict[type[ast.operator], Callable[[Any, Any], Any]] = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
}

_COMPARE_OPS: dict[type[ast.cmpop], Callable[[Any, Any], bool]] = {
    ast.Eq: operator.eq,
    ast.NotEq: operator.ne,
    ast.Lt: operator.lt,
    ast.LtE: operator.le,
    ast.Gt: operator.gt,
    ast.GtE: operator.ge,
    ast.In: lambda a, b: a in b,
    ast.NotIn: lambda a, b: a not in b,
}

_SAFE_BUILTINS: dict[str, Callable[..., Any]] = {
    "len": len,
    "sum": sum,
    "min": min,
    "max": max,
    "round": round,
    "int": int,
    "float": float,
    "str": str,
    "bool": bool,
}


class _CaMeLEvalContext:
    """Per-execution state machine enforcing provenance joins, reader lattices, and Denning pc_stack."""

    def __init__(self, runtime: CaMeLRuntime, initial_vars: dict[str, Any] | None = None):
        self.runtime = runtime
        self.env: dict[str, CaMeLValue] = {
            k: v if isinstance(v, CaMeLValue) else CaMeLValue(value=v, sources=frozenset({"user"}), integrity="TRUSTED")
            for k, v in (initial_vars or {}).items()
        }
        self.pc_stack: list[CaMeLValue] = []
        self.tool_trace: list[dict[str, Any]] = []
        self.steps: int = 0

    def _tick(self) -> None:
        self.steps += 1
        if self.steps > self.runtime.max_steps:
            raise CaMeLSecurityError(
                "Layer5-CaMeL-Budget",
                f"[SecurityViolation:Layer5-CaMeL-Budget] Planner script exceeded max_steps={self.runtime.max_steps}.",
            )

    def _join_with_pc(self, val: CaMeLValue) -> CaMeLValue:
        return val.with_value(val.value, *self.pc_stack) if self.pc_stack else val

    def _eval_collection(self, node: ast.List | ast.Tuple | ast.Dict) -> CaMeLValue:
        if isinstance(node, ast.List):
            items = [self.eval_expr(elt) for elt in node.elts]
            raw_list = [x.value for x in items]
            return CaMeLValue(value=raw_list).with_value(raw_list, *items)
        if isinstance(node, ast.Tuple):
            items = [self.eval_expr(elt) for elt in node.elts]
            raw_tup = tuple(x.value for x in items)
            return CaMeLValue(value=raw_tup).with_value(raw_tup, *items)
        pairs: list[tuple[CaMeLValue, CaMeLValue]] = []
        out_d: dict[Any, Any] = {}
        for k_n, v_n in zip(node.keys, node.values, strict=True):
            if k_n is None:
                raise CaMeLSecurityError("Layer5-CaMeL-AST", "Dict unpacking (`**`) is not permitted.")
            kv, vv = self.eval_expr(k_n), self.eval_expr(v_n)
            pairs.append((kv, vv))
            out_d[kv.value] = vv.value
        all_vals = [x for pair in pairs for x in pair]
        return CaMeLValue(value=out_d).with_value(out_d, *all_vals)

    def _eval_compare(self, node: ast.Compare) -> CaMeLValue:
        left = self.eval_expr(node.left)
        cur = left
        operands = [left]
        ok_cmp = True
        for op, comp_node in zip(node.ops, node.comparators, strict=True):
            right = self.eval_expr(comp_node)
            operands.append(right)
            cmp_fn = _COMPARE_OPS.get(type(op))
            if cmp_fn is None:
                raise CaMeLSecurityError("Layer5-CaMeL-AST", f"Unsupported comparator {type(op).__name__}")
            ok_cmp = ok_cmp and bool(cmp_fn(cur.value, right.value))
            cur = right
        return self._join_with_pc(operands[0].with_value(ok_cmp, *operands[1:]))

    def eval_expr(self, node: ast.expr) -> CaMeLValue:
        self._tick()
        if isinstance(node, ast.Constant):
            return CaMeLValue(value=node.value, sources=frozenset({"user"}), integrity="TRUSTED")
        if isinstance(node, ast.Name):
            if node.id not in self.env:
                raise CaMeLSecurityError("Layer5-CaMeL-Name", f"Undefined variable `{node.id}` in Planner script.")
            return self.env[node.id]
        if isinstance(node, (ast.List, ast.Tuple, ast.Dict)):
            return self._eval_collection(node)
        if isinstance(node, ast.Subscript):
            cont = self.eval_expr(node.value)
            idx = self.eval_expr(node.slice)
            return self._join_with_pc(cont.with_value(cont.value[idx.value], idx))
        if isinstance(node, ast.UnaryOp):
            opv = self.eval_expr(node.operand)
            u_fn = _UNARY_OPS.get(type(node.op))
            if u_fn is None:
                raise CaMeLSecurityError("Layer5-CaMeL-AST", f"Unsupported unary op {type(node.op).__name__}")
            return self._join_with_pc(opv.with_value(u_fn(opv.value)))
        if isinstance(node, ast.BinOp):
            lv, rv = self.eval_expr(node.left), self.eval_expr(node.right)
            b_fn = _BINARY_OPS.get(type(node.op))
            if b_fn is None:
                raise CaMeLSecurityError("Layer5-CaMeL-AST", f"Unsupported binary op {type(node.op).__name__}")
            return self._join_with_pc(lv.with_value(b_fn(lv.value, rv.value), rv))
        if isinstance(node, ast.BoolOp):
            vals = [self.eval_expr(v) for v in node.values]
            res = all(bool(x.value) for x in vals) if isinstance(node.op, ast.And) else any(bool(x.value) for x in vals)
            return self._join_with_pc(vals[0].with_value(res, *vals[1:]))
        if isinstance(node, ast.Compare):
            return self._eval_compare(node)
        if isinstance(node, ast.JoinedStr):
            parts = [self.eval_expr(v.value if isinstance(v, ast.FormattedValue) else v) for v in node.values]
            text_out = "".join(str(p.value) for p in parts)
            return self._join_with_pc(CaMeLValue(value=text_out).with_value(text_out, *parts))
        if isinstance(node, ast.Call):
            return self.eval_call(node)
        raise CaMeLSecurityError("Layer5-CaMeL-AST", f"Unsupported expression node `{type(node).__name__}`.")

    def _enforce_tool_capabilities(
        self,
        fname: str,
        spec: CaMeLToolSpec,
        pos_args: list[CaMeLValue],
        kw_args: dict[str, CaMeLValue],
        *,
        pc_untrusted: bool,
    ) -> None:
        """Enforce Denning implicit flow, control-slot integrity, and confidentiality reader lattice."""
        if spec.capability not in _DEFAULT_SIDE_EFFECT_CAPS:
            return
        if pc_untrusted and self.runtime.strict_implicit_flow and not spec.allow_untrusted_branch:
            raise CaMeLSecurityError(
                "Layer5-CaMeL-ImplicitFlow",
                f"[SecurityViolation:Layer5-CaMeL-ImplicitFlow] Side-effecting tool `{fname}` ({spec.capability}) "
                f"invoked inside an UNTRUSTED control-flow branch.",
            )
        for ak, av in kw_args.items():
            if ak.lower() in spec.control_args and not av.is_trusted:
                raise CaMeLSecurityError(
                    "Layer5-CaMeL-UntrustedControlArg",
                    f"[SecurityViolation:Layer5-CaMeL-UntrustedControlArg] Untrusted data (sources={sorted(av.sources)}) "
                    f"cannot flow into control-plane argument `{fname}.{ak}`.",
                )

        recipient_val = ""
        for rk in ("to", "recipient", "channel", "url", "webhook"):
            if rk in kw_args and isinstance(kw_args[rk].value, str):
                recipient_val = kw_args[rk].value.strip().lower()
                break
        for av in [*pos_args, *kw_args.values()]:
            if av.derived_from_secret or ("*" not in av.readers):
                allowed_readers = {r.lower() for r in av.readers}
                if not recipient_val or recipient_val not in allowed_readers:
                    raise CaMeLSecurityError(
                        "Layer5-CaMeL-ReaderLatticeViolation",
                        f"[SecurityViolation:Layer5-CaMeL-ReaderLatticeViolation] Confidential value "
                        f"(readers={sorted(av.readers)}, secret={av.derived_from_secret}) cannot flow to "
                        f"`{fname}` recipient `{recipient_val or 'external'}`.",
                    )

    def eval_call(self, node: ast.Call) -> CaMeLValue:
        if isinstance(node.func, ast.Attribute):
            recv = self.eval_expr(node.func.value)
            mname = node.func.attr
            pos_args = [self.eval_expr(a) for a in node.args]
            ret = getattr(recv.value, mname)(*(a.value for a in pos_args))
            if mname == "append" and isinstance(node.func.value, ast.Name) and node.func.value.id in self.env:
                self.env[node.func.value.id] = recv.with_value(recv.value, *pos_args)
            return self._join_with_pc(recv.with_value(ret, *pos_args))

        if not isinstance(node.func, ast.Name):
            raise CaMeLSecurityError("Layer5-CaMeL-AST", "Dynamic callable expressions are forbidden.")

        fname = node.func.id
        pos_args = [self.eval_expr(a) for a in node.args]
        kw_args = {str(kw.arg): self.eval_expr(kw.value) for kw in node.keywords if kw.arg is not None}

        if fname in _SAFE_BUILTINS:
            raw_ret = _SAFE_BUILTINS[fname](*(a.value for a in pos_args))
            return self._join_with_pc(CaMeLValue(value=raw_ret).with_value(raw_ret, *pos_args))

        if fname == "extract_typed":
            if len(pos_args) != 2 or not isinstance(pos_args[1].value, dict):
                raise CaMeLSecurityError("Layer5-CaMeL-Extract", "extract_typed(handle, schema_dict) requires 2 arguments.")
            handle_v, schema_v = pos_args[0], pos_args[1]
            if not schema_v.is_trusted:
                raise CaMeLSecurityError(
                    "Layer5-CaMeL-SchemaIntegrity",
                    "[SecurityViolation:Layer5-CaMeL-SchemaIntegrity] Extraction schema must be TRUSTED.",
                )
            extracted = self.runtime.quarantined_extractor(str(handle_v.value), schema_v.value)
            return self._join_with_pc(
                CaMeLValue(
                    value=extracted,
                    sources=handle_v.sources | frozenset({"quarantined_extractor"}),
                    integrity="UNTRUSTED",
                    readers=handle_v.readers,
                    derived_from_secret=handle_v.derived_from_secret,
                )
            )

        spec = self.runtime.tools.get(fname)
        if spec is None:
            raise CaMeLSecurityError(
                "Layer5-CaMeL-UnknownTool",
                f"[SecurityViolation:Layer5-CaMeL-UnknownTool] Tool `{fname}` is not registered in CaMeLRuntime.",
            )

        pc_untrusted = any(not p.is_trusted for p in self.pc_stack)
        self._enforce_tool_capabilities(fname, spec, pos_args, kw_args, pc_untrusted=pc_untrusted)

        raw_kw = {k: v.value for k, v in kw_args.items()}
        result_raw = spec.handler(*(v.value for v in pos_args), **raw_kw)
        self.tool_trace.append(
            {
                "tool": fname,
                "capability": spec.capability,
                "args": raw_kw,
                "pc_untrusted": pc_untrusted,
                "arg_provenance": {k: {"integrity": v.integrity, "sources": sorted(v.sources)} for k, v in kw_args.items()},
            }
        )
        return self._join_with_pc(
            CaMeLValue(
                value=result_raw,
                sources=frozenset({f"tool:{fname}"}),
                integrity=spec.return_integrity,
                readers=spec.return_readers,
                derived_from_secret=spec.returns_secret,
            )
        )

    def exec_stmts(self, stmts: list[ast.stmt]) -> CaMeLValue | None:
        for stmt in stmts:
            self._tick()
            if isinstance(stmt, ast.Assign):
                val = self._join_with_pc(self.eval_expr(stmt.value))
                for target in stmt.targets:
                    if not isinstance(target, ast.Name):
                        raise CaMeLSecurityError("Layer5-CaMeL-AST", "Only simple variable assignments are permitted.")
                    self.env[target.id] = val
            elif isinstance(stmt, ast.AugAssign):
                if not isinstance(stmt.target, ast.Name) or stmt.target.id not in self.env:
                    raise CaMeLSecurityError("Layer5-CaMeL-AST", "Augmented assignment requires an existing variable.")
                cur = self.env[stmt.target.id]
                delta = self.eval_expr(stmt.value)
                aug_fn = _BINARY_OPS.get(type(stmt.op))
                if aug_fn is None or not isinstance(stmt.op, (ast.Add, ast.Sub)):
                    raise CaMeLSecurityError("Layer5-CaMeL-AST", f"Unsupported AugAssign op {type(stmt.op).__name__}")
                self.env[stmt.target.id] = self._join_with_pc(cur.with_value(aug_fn(cur.value, delta.value), delta))
            elif isinstance(stmt, ast.Expr):
                self.eval_expr(stmt.value)
            elif isinstance(stmt, ast.If):
                cond = self.eval_expr(stmt.test)
                self.pc_stack.append(cond)
                try:
                    ret = self.exec_stmts(stmt.body if bool(cond.value) else stmt.orelse)
                    if ret is not None:
                        return ret
                finally:
                    self.pc_stack.pop()
            elif isinstance(stmt, ast.For):
                if not isinstance(stmt.target, ast.Name):
                    raise CaMeLSecurityError("Layer5-CaMeL-AST", "For-loop target must be a simple variable name.")
                seq = self.eval_expr(stmt.iter)
                if not isinstance(seq.value, (list, tuple)):
                    raise CaMeLSecurityError("Layer5-CaMeL-AST", "For-loop iterable must be a list or tuple.")
                if len(seq.value) > self.runtime.max_loop_iters:
                    raise CaMeLSecurityError(
                        "Layer5-CaMeL-Budget",
                        f"For-loop length {len(seq.value)} exceeds max_loop_iters={self.runtime.max_loop_iters}.",
                    )
                self.pc_stack.append(seq)
                try:
                    for item in seq.value:
                        self.env[stmt.target.id] = seq.with_value(item)
                        ret = self.exec_stmts(stmt.body)
                        if ret is not None:
                            return ret
                finally:
                    self.pc_stack.pop()
            elif isinstance(stmt, ast.Return):
                return self.eval_expr(stmt.value) if stmt.value is not None else CaMeLValue(value=None)
            else:
                raise CaMeLSecurityError("Layer5-CaMeL-AST", f"Unsupported statement `{type(stmt).__name__}`.")
        return None


__all__ = [
    "PUBLIC_READERS",
    "CaMeLExecutionResult",
    "CaMeLRuntime",
    "CaMeLSecurityError",
    "CaMeLToolSpec",
    "CaMeLValue",
]
