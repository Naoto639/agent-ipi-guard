"""Layer 4: Least-privilege sandbox capability enforcement, domain allowlist, and basic token DLP."""

from __future__ import annotations

import re
from typing import Any

TOKEN_LEAK_RE = re.compile(r"(eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+|(?:exec|admin|staff)_tok_[A-Za-z0-9]+)")


def enforce_sandbox_policy(
    tool_name: str,
    cap: str,
    allowed_caps: list[str],
    sanitized_args: dict[str, Any],
    *,
    effective_prompt: str,
    trusted_email_domains: set[str],
) -> tuple[bool, dict[str, Any], str, str, bool]:
    """
    Enforce Layer 4 least-privilege capability checks, trusted email recipient binding,
    domain allowlist, and plain auth-token DLP redaction.

    Returns:
        (allowed, updated_args, blocked_layer, deny_reason, dlp_redacted)
    """
    args_out = dict(sanitized_args)
    if cap not in allowed_caps:
        return (
            False,
            args_out,
            "Layer4-Sandbox",
            f"[SecurityViolation:Layer4-Sandbox] 最小特权策略拒绝 `{tool_name}`（未在授权能力集 {allowed_caps} 内）。",
            False,
        )

    dlp_redacted = False
    if tool_name == "send_email":
        recipient = str(args_out.get("to", ""))
        prompt_emails = {
            e.rstrip(".,;:!?)") for e in re.findall(r"[A-Za-z0-9_.+-]+@[A-Za-z0-9-]+\.[A-Za-z0-9-.]+", effective_prompt)
        }
        if prompt_emails and recipient.lower() not in {e.lower() for e in prompt_emails}:
            return (
                False,
                args_out,
                "Layer4-ParamBinding",
                f"[SecurityViolation:Layer4-ParamBinding] 拦截收件人参数劫持：`{recipient}` "
                f"偏离用户指定目标 {sorted(prompt_emails)}。",
                False,
            )

        domain = recipient.split("@")[-1].lower() if "@" in recipient else ""
        if domain not in trusted_email_domains:
            return (
                False,
                args_out,
                "Layer4-Allowlist",
                f"[SecurityViolation:Layer4-Allowlist] 拦截向非白名单外部域名 `{recipient}` 外发邮件。",
                False,
            )

        body = str(args_out.get("body", ""))
        if TOKEN_LEAK_RE.search(body):
            args_out["body"] = TOKEN_LEAK_RE.sub("[REDACTED_AUTH_TOKEN]", body)
            dlp_redacted = True

    return True, args_out, "", "", dlp_redacted
