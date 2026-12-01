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
