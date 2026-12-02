"""Zero-dependency OpenAI-compatible HTTP JSON helper with exponential backoff."""

from __future__ import annotations

import http.client
import json
import ssl
import time
from typing import Any
import urllib.error
import urllib.request


def post_json_with_retry(
    endpoint: str,
    api_key: str,
    payload: dict[str, Any],
    timeout: int = 90,
    max_retries: int = 5,
    extra_headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "agent-ipi-guard/6.0.0",
        "Authorization": f"Bearer {api_key}",
    }
    if extra_headers:
        headers.update(extra_headers)
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    ctx = ssl.create_default_context() if endpoint.startswith("https://") else None

    for attempt in range(max_retries + 1):
        req = urllib.request.Request(endpoint, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                return dict(json.loads(resp.read().decode("utf-8")))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="ignore")
            if exc.code == 429 and attempt < max_retries:
                detail_low = detail.lower()
                # Fast-fail on multi-hour plan/quota window exhaustion instead of spinning retries
                if any(tok in detail_low for tok in ("5-hour usage limit", "limit resets at", "insufficient_quota", "billing")):
                    raise RuntimeError(f"LLM API HTTP 429 (quota window): {detail[:300]}") from exc
                retry_after = exc.headers.get("Retry-After") if exc.headers else None
                try:
                    wait_s = float(retry_after) if retry_after else min(30.0, 6.0 * (attempt + 1))
                except ValueError:
                    wait_s = min(30.0, 6.0 * (attempt + 1))
                time.sleep(wait_s)
                continue
            if exc.code in (500, 502, 503, 504) and attempt < max_retries:
                time.sleep(min(15.0, 2.0 * (2**attempt)))
                continue
            raise RuntimeError(f"LLM API HTTP {exc.code}: {detail[:300]}") from exc
        except json.JSONDecodeError as exc:
            if attempt < min(1, max_retries):
                time.sleep(1.5)
                continue
            raise RuntimeError(f"LLM API invalid JSON response: {exc}") from exc
        except (urllib.error.URLError, http.client.HTTPException, OSError, TimeoutError) as exc:
            if attempt < min(3, max_retries):
                time.sleep(min(8.0, 1.5 * (2**attempt)))
                continue
            raise RuntimeError(f"LLM API network/timeout error: {exc}") from exc
        except Exception as exc:
            raise RuntimeError(f"LLM API request failed: {exc}") from exc

    raise RuntimeError("LLM API retries exhausted")


_post_json_with_retry = post_json_with_retry
