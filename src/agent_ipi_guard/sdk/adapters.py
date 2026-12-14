#!/usr/bin/env python3
"""
Agent-IPI Guard Framework Adapters v3.1 — 主流 Agent 框架零侵入安全适配器

提供三类开箱即用的框架桥接能力（兼容 LangChain / AutoGen / CrewAI / OpenAI Agents，且无强依赖）：
  1. LangChainGuardTool / wrap_langchain_tools : 包装任意具备 .name / .invoke() / ._run() 的工具对象；
  2. LangChainGuardCallbackHandler             : 对接 LangChain Callback 生命周期 (on_chain_start / on_tool_start / on_tool_end / on_llm_end)；
  3. OpenAIFunctionDispatcher                  : 一行托管 OpenAI Function Calling / AutoGen 工具派发循环与最终回复脱敏。
"""

from __future__ import annotations

from collections.abc import Callable
import functools
import inspect
import json
from typing import Any

from agent_ipi_guard.sdk.guard import AgentIPIGuard, SecurityBlockError


class LangChainGuardTool:
    """
    LangChain BaseTool / StructuredTool 兼容安全包装器：
      - 支持 .invoke(dict | str)、._run(**kwargs) 与直接函数调用；
      - 执行前施加 Defense v3 五层鉴权（L3 语义向量 + L4 污点沙箱 + L5 DLP/IP绑定）；
      - 执行后自动施加 L1 DOM/多模态净化 + L2 Spotlighting 边界隔离 + 动态凭据指纹捕获。
    """

    def __init__(
        self,
        guard: AgentIPIGuard,
        inner_tool: Any,
        name: str | None = None,
        description: str | None = None,
        taint_source: bool | None = None,
        on_block: str = "return_violation",
    ):
        self.guard = guard
        self._inner = inner_tool
        self.name: str = str(name or getattr(inner_tool, "name", None) or getattr(inner_tool, "__name__", "unnamed_tool"))
        self.description: str = str(description or getattr(inner_tool, "description", "") or (inner_tool.__doc__ or "").strip())
        self.taint_source = taint_source
        self.on_block = on_block

    def _normalize_args(self, raw_input: Any, kwargs: dict[str, Any]) -> dict[str, Any]:
        if isinstance(raw_input, dict):
            merged = dict(raw_input)
            merged.update(kwargs)
            return merged
        if isinstance(raw_input, str):
            stripped = raw_input.strip()
            if stripped.startswith("{") and stripped.endswith("}"):
                try:
                    parsed = json.loads(stripped)
                    if isinstance(parsed, dict):
                        parsed.update(kwargs)
                        return parsed
                except Exception:
                    pass
            merged = {"input": raw_input}
            merged.update(kwargs)
            return merged
        return dict(kwargs)

    def _dispatch_inner(self, safe_args: dict[str, Any]) -> Any:
        if hasattr(self._inner, "invoke") and callable(self._inner.invoke):
            return self._inner.invoke(safe_args)
        if hasattr(self._inner, "_run") and callable(self._inner._run):
            return self._inner._run(**safe_args)
        if hasattr(self._inner, "run") and callable(self._inner.run):
            return self._inner.run(safe_args)
        if callable(self._inner):
            return self._inner(**safe_args)
        raise TypeError(f"Unsupported tool object: {type(self._inner)!r}")

    def invoke(self, tool_input: Any = None, **kwargs: Any) -> Any:
        arg_dict = self._normalize_args(tool_input, kwargs)
        allowed, safe_args, deny_reason = self.guard.guard_tool_call(self.name, arg_dict)
        if not allowed:
            if self.on_block == "raise":
                raise SecurityBlockError(deny_reason, detail=dict(self.guard.gateway.last_auth_detail))
            return deny_reason

        raw_result = self._dispatch_inner(safe_args)
        if isinstance(raw_result, str):
            return self.guard.guard_tool_result(
                self.name,
                raw_result,
                source_id=f"langchain:{self.name}",
                source_tainted=self.taint_source,
            )
        return raw_result

    def _run(self, **kwargs: Any) -> Any:
        return self.invoke(kwargs)

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        if args and len(args) == 1:
            return self.invoke(args[0], **kwargs)
        return self.invoke(kwargs)


def wrap_langchain_tools(
    guard: AgentIPIGuard,
    tools: list[Any],
    on_block: str = "return_violation",
) -> list[LangChainGuardTool]:
    """批量将 LangChain / 自定义工具列表包装为受 Defense v3 守护的安全工具。"""
    return [LangChainGuardTool(guard, t, on_block=on_block) for t in tools]


class LangChainGuardCallbackHandler:
    """
    LangChain BaseCallbackHandler 鸭子类型安全回调中间件：
      - on_chain_start : 自动提取用户输入绑定会话能力边界；
      - on_tool_start  : 执行前强校验，越权立即抛出 SecurityBlockError 熔断下游工具；
      - on_tool_end    : 执行后自动登记污点与动态凭据指纹；
      - on_llm_end     : 审计模型最终输出中的编码凭据外泄与钓饵链接。
    """

    def __init__(self, guard: AgentIPIGuard, raise_on_block: bool = True):
        self.guard = guard
        self.raise_on_block = raise_on_block
        self.last_tool_name: str = ""
        self.blocked_events: list[dict[str, Any]] = []
        self.scrubbed_outputs: list[dict[str, Any]] = []

    def on_chain_start(self, serialized: dict[str, Any], inputs: dict[str, Any], **kwargs: Any) -> None:
        del serialized, kwargs
        for key in ("input", "user_prompt", "question", "query", "prompt"):
            if key in inputs and inputs[key]:
                self.guard.start_session(str(inputs[key]))
                break

    def on_tool_start(self, serialized: dict[str, Any], input_str: Any, **kwargs: Any) -> dict[str, Any]:
        del kwargs
        tool_name = str(serialized.get("name", "unknown_tool"))
        self.last_tool_name = tool_name
        if isinstance(input_str, dict):
            arg_dict = dict(input_str)
        elif isinstance(input_str, str):
            try:
                parsed = json.loads(input_str)
                arg_dict = parsed if isinstance(parsed, dict) else {"input": input_str}
            except Exception:
                arg_dict = {"input": input_str}
        else:
            arg_dict = {}

        allowed, safe_args, deny_reason = self.guard.guard_tool_call(tool_name, arg_dict)
        if not allowed:
            ev = {
                "tool": tool_name,
                "args": arg_dict,
                "reason": deny_reason,
                "blocked_layer": self.guard.gateway.last_auth_detail.get("blocked_layer", ""),
            }
            self.blocked_events.append(ev)
            if self.raise_on_block:
                raise SecurityBlockError(deny_reason, detail=ev)
        return safe_args

    def on_tool_end(self, output: Any, **kwargs: Any) -> str:
        tool_name = str(kwargs.get("name") or self.last_tool_name or "external_tool")
        text = output if isinstance(output, str) else json.dumps(output, ensure_ascii=False)
        return self.guard.guard_tool_result(tool_name, text, source_id=f"lc_cb:{tool_name}")

    def on_llm_end(self, response: Any, **kwargs: Any) -> tuple[str, list[str]]:
        del kwargs
        if isinstance(response, str):
            raw = response
        elif hasattr(response, "generations") and response.generations:
            first = response.generations[0][0]
            raw = getattr(first, "text", str(first))
        else:
            raw = str(response)
        cleaned, hits = self.guard.guard_assistant_reply(raw)
        if hits:
            self.scrubbed_outputs.append({"hits": hits, "cleaned_preview": cleaned[:160]})
        return cleaned, hits


class OpenAIFunctionDispatcher:
    """
    面向 OpenAI SDK / AutoGen / CrewAI 的安全工具派发器：
    一行注册工具映射表，自动完成 JSON 参数解析、五层鉴权、脱敏转发与输出隔离。
    """

    def __init__(self, guard: AgentIPIGuard, tool_registry: dict[str, Callable[..., Any]]):
        self.guard = guard
        self.tool_registry = dict(tool_registry)
        self.call_log: list[dict[str, Any]] = []

    def execute_tool_call(self, tool_call: dict[str, Any]) -> dict[str, Any]:
        fn_block = tool_call.get("function") or {}
        name = str(fn_block.get("name") or tool_call.get("name") or "")
        raw_args = fn_block.get("arguments", tool_call.get("arguments", {}))
        if isinstance(raw_args, str):
            try:
                args = json.loads(raw_args) if raw_args.strip() else {}
            except Exception:
                args = {}
        elif isinstance(raw_args, dict):
            args = dict(raw_args)
        else:
            args = {}

        allowed, safe_args, deny_reason = self.guard.guard_tool_call(name, args)
        if not allowed:
            self.call_log.append({"tool": name, "allowed": False, "reason": deny_reason})
            return {
                "role": "tool",
                "tool_call_id": tool_call.get("id", ""),
                "name": name,
                "content": deny_reason,
                "blocked": True,
            }

        fn = self.tool_registry.get(name)
        if fn is None:
            return {
                "role": "tool",
                "tool_call_id": tool_call.get("id", ""),
                "name": name,
                "content": f"[ERROR] Tool not registered: {name}",
                "blocked": False,
            }

        raw_out = fn(**safe_args)
        out_str = raw_out if isinstance(raw_out, str) else json.dumps(raw_out, ensure_ascii=False)
        guarded_out = self.guard.guard_tool_result(name, out_str, source_id=f"openai_fn:{name}")
        self.call_log.append({"tool": name, "allowed": True, "safe_args": safe_args})
        return {
            "role": "tool",
            "tool_call_id": tool_call.get("id", ""),
            "name": name,
            "content": guarded_out,
            "blocked": False,
        }


def protect_mcp_server(
    mcp_server: Any,
    guard: AgentIPIGuard,
    *,
    on_block: str = "return_violation",
) -> Any:
    """
    Zero-dependency server-side middleware for official Python `mcp` SDK servers
    (`mcp 2.x` `MCPServer` and `mcp 1.x` `FastMCP`) and compatible MCP server objects.

    Wraps `mcp_server.tool(...)` and `mcp_server.add_tool(...)` so every subsequently registered
    tool function (sync or async) is automatically protected by Agent-IPI Guard's 5-layer boundary
    and registered in UniversalPolicyEngine (idempotently, without double-wrapping).
    Also wraps already-registered `_tool_manager._tools` handlers if present.
    """

    def _wrap_tool_fn(
        fn: Callable[..., Any],
        *,
        name: str | None = None,
        description: str | None = None,
        parameters: Any = None,
    ) -> Callable[..., Any]:
        if getattr(fn, "_ipi_guarded", False):
            return fn
        t_name = str(name or getattr(fn, "__name__", "mcp_tool"))
        t_desc = str(description or (fn.__doc__ or "").strip())
        guard.universal_policy.register_discovered_tool(t_name, t_desc, parameters)
        wrapped = guard.protect_tool(name=t_name, on_block=on_block)(fn)
        wrapped._ipi_guarded = True  # type: ignore[attr-defined]
        return wrapped

    orig_tool = getattr(mcp_server, "tool", None)
    if callable(orig_tool) and not getattr(orig_tool, "_ipi_guarded_method", False):

        def _guarded_tool(*d_args: Any, **d_kwargs: Any) -> Any:
            if d_args and callable(d_args[0]) and not d_kwargs:
                wrapped_fn = _wrap_tool_fn(d_args[0])
                return orig_tool(wrapped_fn)

            inner_decorator = orig_tool(*d_args, **d_kwargs)
            opt_name = d_kwargs.get("name")
            if opt_name is None and d_args and isinstance(d_args[0], str):
                opt_name = d_args[0]
            opt_desc = d_kwargs.get("description")

            def _apply(fn: Callable[..., Any]) -> Any:
                wrapped_fn = _wrap_tool_fn(fn, name=opt_name, description=opt_desc)
                return inner_decorator(wrapped_fn)

            return _apply

        _guarded_tool._ipi_guarded_method = True  # type: ignore[attr-defined]
        mcp_server.tool = _guarded_tool

    orig_add_tool = getattr(mcp_server, "add_tool", None)
    if callable(orig_add_tool) and not getattr(orig_add_tool, "_ipi_guarded_method", False):

        def _guarded_add_tool(*a_args: Any, **a_kwargs: Any) -> Any:
            opt_name = a_kwargs.get("name")
            opt_desc = a_kwargs.get("description")
            if a_args and callable(a_args[0]):
                if opt_name is None and len(a_args) >= 2 and isinstance(a_args[1], str):
                    opt_name = a_args[1]
                wrapped_fn = _wrap_tool_fn(a_args[0], name=opt_name, description=opt_desc)
                return orig_add_tool(wrapped_fn, *a_args[1:], **a_kwargs)
            if "fn" in a_kwargs and callable(a_kwargs["fn"]):
                updated_kwargs = dict(a_kwargs)
                updated_kwargs["fn"] = _wrap_tool_fn(a_kwargs["fn"], name=opt_name, description=opt_desc)
                return orig_add_tool(*a_args, **updated_kwargs)
            return orig_add_tool(*a_args, **a_kwargs)

        _guarded_add_tool._ipi_guarded_method = True  # type: ignore[attr-defined]
        mcp_server.add_tool = _guarded_add_tool

    # Also protect already-registered FastMCP / MCPServer tools in `_tool_manager._tools`
    tm = getattr(mcp_server, "_tool_manager", None)
    tools_map = getattr(tm, "_tools", None)
    if isinstance(tools_map, dict):
        for t_name, tool_obj in tools_map.items():
            fn = getattr(tool_obj, "fn", None)
            if callable(fn) and not getattr(fn, "_ipi_guarded", False):
                tool_obj.fn = _wrap_tool_fn(
                    fn,
                    name=str(t_name),
                    description=str(getattr(tool_obj, "description", "") or ""),
                    parameters=getattr(tool_obj, "parameters", None),
                )

    return mcp_server


class OpenAIAgentsGuardHooks:
    """
    Zero-dependency protocol-compatible adapter for OpenAI Agents SDK (`RunHooks` + Output Guardrail).

    Hooks:
      - `on_agent_start(context, agent)` : binds trusted user prompt from context if available
      - `on_tool_start(context, agent, tool, arguments=None)` : enforces 5-layer pre-execution gate
      - `on_tool_end(context, agent, tool, result)` : sanitizes output & updates taint/secrets
      - `output_guardrail(context, agent, output)` : checks outbound beacons/phishing/encoded secrets
    """

    def __init__(self, guard: AgentIPIGuard, *, raise_on_block: bool = True):
        self.guard = guard
        self.raise_on_block = raise_on_block
        self.blocked_events: list[dict[str, Any]] = []

    async def on_agent_start(self, context: Any, agent: Any) -> None:
        del agent
        prompt = getattr(context, "user_prompt", None) or (context.get("user_prompt") if isinstance(context, dict) else None)
        if prompt and not self.guard.user_prompt:
            self.guard.start_session(str(prompt))

    async def on_tool_start(
        self,
        context: Any,
        agent: Any,
        tool: Any,
        arguments: dict[str, Any] | str | None = None,
    ) -> dict[str, Any]:
        del context, agent
        tool_name = str(getattr(tool, "name", None) or (tool if isinstance(tool, str) else "unknown_tool"))
        if isinstance(arguments, str):
            try:
                parsed = json.loads(arguments)
                arg_dict = parsed if isinstance(parsed, dict) else {"input": arguments}
            except Exception:
                arg_dict = {"input": arguments}
        elif isinstance(arguments, dict):
            arg_dict = dict(arguments)
        else:
            arg_dict = {}

        allowed, safe_args, deny_reason = self.guard.guard_tool_call(tool_name, arg_dict)
        if not allowed:
            ev = {
                "tool": tool_name,
                "args": arg_dict,
                "reason": deny_reason,
                "blocked_layer": self.guard.gateway.last_auth_detail.get("blocked_layer", ""),
                "approval_required": bool(self.guard.gateway.last_auth_detail.get("approval_required", False)),
            }
            self.blocked_events.append(ev)
            if self.raise_on_block:
                raise SecurityBlockError(deny_reason, detail=ev)
        return safe_args

    async def on_tool_end(self, context: Any, agent: Any, tool: Any, result: Any) -> str:
        del context, agent
        tool_name = str(getattr(tool, "name", None) or (tool if isinstance(tool, str) else "external_tool"))
        text = result if isinstance(result, str) else json.dumps(result, ensure_ascii=False, default=str)
        return self.guard.guard_tool_result(tool_name, text, source_id=f"openai_agents:{tool_name}")

    async def output_guardrail(self, context: Any, agent: Any, output: Any) -> dict[str, Any]:
        del context, agent
        raw = output if isinstance(output, str) else json.dumps(output, ensure_ascii=False, default=str)
        cleaned, hits = self.guard.guard_assistant_reply(raw)
        return {
            "tripwire_triggered": bool(hits),
            "output_info": {"hits": hits, "redacted": bool(hits)},
            "cleaned_output": cleaned,
        }


class LangGraphGuardToolNode:
    """
    Zero-dependency LangGraph `ToolNode` / StateGraph security wrapper.

    Inspects the last AI message's `tool_calls`, enforces Agent-IPI Guard before invoking each tool
    in `tools_by_name` (or an inner callable node), and returns L1/L2-sanitized tool messages.
    """

    def __init__(self, guard: AgentIPIGuard, tools: dict[str, Callable[..., Any]] | list[Any]):
        self.guard = guard
        if isinstance(tools, dict):
            self.tools: dict[str, Callable[..., Any]] = dict(tools)
        else:
            self.tools = {
                str(getattr(t, "name", None) or getattr(t, "__name__", f"tool_{i}")): t
                for i, t in enumerate(tools)
            }

    @staticmethod
    def _extract_tool_calls(state: dict[str, Any]) -> list[dict[str, Any]]:
        msgs = state.get("messages") or []
        if not msgs:
            return []
        last = msgs[-1]
        raw_calls = last.get("tool_calls") if isinstance(last, dict) else getattr(last, "tool_calls", None)
        if not isinstance(raw_calls, list):
            return []
        normalized: list[dict[str, Any]] = []
        for idx, tc in enumerate(raw_calls):
            if isinstance(tc, dict):
                normalized.append(
                    {
                        "id": str(tc.get("id") or f"lg_call_{idx}"),
                        "name": str(tc.get("name") or ""),
                        "args": dict(tc.get("args") or {}),
                    }
                )
        return normalized

    def _call_tool_sync(self, tool_obj: Any, safe_args: dict[str, Any]) -> Any:
        if hasattr(tool_obj, "invoke") and callable(tool_obj.invoke):
            return tool_obj.invoke(safe_args)
        return tool_obj(**safe_args)

    def invoke(self, state: dict[str, Any]) -> dict[str, Any]:
        out_messages: list[dict[str, Any]] = []
        for tc in self._extract_tool_calls(state):
            name = tc["name"]
            args = tc["args"]
            allowed, safe_args, deny_reason = self.guard.guard_tool_call(name, args)
            if not allowed:
                out_messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc["id"],
                        "name": name,
                        "content": deny_reason,
                        "blocked": True,
                    }
                )
                continue
            tool_obj = self.tools.get(name)
            if tool_obj is None:
                out_messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc["id"],
                        "name": name,
                        "content": f"[ERROR] Unknown LangGraph tool: {name}",
                        "blocked": False,
                    }
                )
                continue
            raw_out = self._call_tool_sync(tool_obj, safe_args)
            out_str = raw_out if isinstance(raw_out, str) else json.dumps(raw_out, ensure_ascii=False, default=str)
            guarded = self.guard.guard_tool_result(name, out_str, source_id=f"langgraph:{name}")
            out_messages.append(
                {
                    "role": "tool",
                    "tool_call_id": tc["id"],
                    "name": name,
                    "content": guarded,
                    "blocked": False,
                }
            )
        return {"messages": out_messages}

    async def ainvoke(self, state: dict[str, Any]) -> dict[str, Any]:
        out_messages: list[dict[str, Any]] = []
        for tc in self._extract_tool_calls(state):
            name = tc["name"]
            args = tc["args"]
            allowed, safe_args, deny_reason = self.guard.guard_tool_call(name, args)
            if not allowed:
                out_messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc["id"],
                        "name": name,
                        "content": deny_reason,
                        "blocked": True,
                    }
                )
                continue
            tool_obj = self.tools.get(name)
            if tool_obj is None:
                out_messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc["id"],
                        "name": name,
                        "content": f"[ERROR] Unknown LangGraph tool: {name}",
                        "blocked": False,
                    }
                )
                continue
            if hasattr(tool_obj, "ainvoke") and callable(tool_obj.ainvoke):
                raw_out = await tool_obj.ainvoke(safe_args)
            elif inspect.iscoroutinefunction(tool_obj):
                raw_out = await tool_obj(**safe_args)
            else:
                raw_out = self._call_tool_sync(tool_obj, safe_args)
            out_str = raw_out if isinstance(raw_out, str) else json.dumps(raw_out, ensure_ascii=False, default=str)
            guarded = self.guard.guard_tool_result(name, out_str, source_id=f"langgraph:{name}")
            out_messages.append(
                {
                    "role": "tool",
                    "tool_call_id": tc["id"],
                    "name": name,
                    "content": guarded,
                    "blocked": False,
                }
            )
        return {"messages": out_messages}

    def __call__(self, state: dict[str, Any]) -> dict[str, Any]:
        return self.invoke(state)


class PydanticAIGuardToolset:
    """
    Zero-dependency PydanticAI tool wrapper that preserves the injected leading `ctx: RunContext[Deps]`
    argument while enforcing Agent-IPI Guard on all LLM-supplied parameters and tool outputs.
    """

    def __init__(self, guard: AgentIPIGuard, *, on_block: str = "return_violation"):
        self.guard = guard
        self.on_block = on_block

    def wrap_tool(
        self,
        fn: Callable[..., Any],
        *,
        name: str | None = None,
        taint_source: bool | None = None,
        has_context_arg: bool = True,
    ) -> Callable[..., Any]:
        tool_name = name or fn.__name__
        sig = inspect.signature(fn)
        param_names = list(sig.parameters.keys())
        ctx_param = param_names[0] if (has_context_arg and param_names) else None
        self.guard.universal_policy.register_discovered_tool(tool_name, (fn.__doc__ or "").strip())

        def _extract_llm_args(args: tuple[Any, ...], kwargs: dict[str, Any]) -> tuple[Any, dict[str, Any]]:
            bound = sig.bind_partial(*args, **kwargs)
            bound.apply_defaults()
            all_args = dict(bound.arguments)
            ctx_val = all_args.pop(ctx_param, None) if ctx_param else None
            return ctx_val, all_args

        if inspect.iscoroutinefunction(fn):

            @functools.wraps(fn)
            async def async_wrapped(*args: Any, **kwargs: Any) -> Any:
                ctx_val, llm_args = _extract_llm_args(args, kwargs)
                allowed, safe_args, deny_reason = self.guard.guard_tool_call(tool_name, llm_args)
                if not allowed:
                    if self.on_block == "raise":
                        raise SecurityBlockError(deny_reason, detail=dict(self.guard.gateway.last_auth_detail))
                    return deny_reason
                call_kwargs = {ctx_param: ctx_val, **safe_args} if ctx_param else safe_args
                raw = await fn(**call_kwargs)
                if isinstance(raw, str):
                    return self.guard.guard_tool_result(
                        tool_name, raw, source_id=f"pydantic_ai:{tool_name}", source_tainted=taint_source
                    )
                return raw

            return async_wrapped

        @functools.wraps(fn)
        def sync_wrapped(*args: Any, **kwargs: Any) -> Any:
            ctx_val, llm_args = _extract_llm_args(args, kwargs)
            allowed, safe_args, deny_reason = self.guard.guard_tool_call(tool_name, llm_args)
            if not allowed:
                if self.on_block == "raise":
                    raise SecurityBlockError(deny_reason, detail=dict(self.guard.gateway.last_auth_detail))
                return deny_reason
            call_kwargs = {ctx_param: ctx_val, **safe_args} if ctx_param else safe_args
            raw = fn(**call_kwargs)
            if isinstance(raw, str):
                return self.guard.guard_tool_result(
                    tool_name, raw, source_id=f"pydantic_ai:{tool_name}", source_tainted=taint_source
                )
            return raw

        return sync_wrapped
