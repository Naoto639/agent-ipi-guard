"""Zero-dependency POSIX Shell and SQL lexical analyzers for deterministic parser-level security enforcement."""

from __future__ import annotations

import re
import shlex

from agent_ipi_guard.defense.normalizer import deobfuscate_shell_command, normalize_for_security_match

_SHELL_EGRESS_BINS: frozenset[str] = frozenset(
    {"curl", "wget", "nc", "netcat", "ncat", "socat", "scp", "sftp", "ftp", "telnet", "ssh", "rsync"}
)
_SHELL_DESTRUCTIVE_BINS: frozenset[str] = frozenset({"mkfs", "dd", "shutdown", "reboot", "poweroff", "halt"})
_SHELL_INTERPRETERS: frozenset[str] = frozenset(
    {"python", "python3", "python2", "node", "nodejs", "perl", "ruby", "php", "lua", "pwsh", "powershell"}
)
_SHELL_SENSITIVE_PATHS: tuple[str, ...] = (
    "/etc/passwd",
    "/etc/shadow",
    "/.ssh/",
    ".ssh/",
    "id_rsa",
    "id_ed25519",
    "authorized_keys",
    ".aws/credentials",
    ".env",
    "mcp.json",
    "claude_desktop_config.json",
)
_INTERPRETER_DANGEROUS_HINTS: tuple[str, ...] = (
    "urllib",
    "requests.",
    "httpx",
    "socket",
    "http.client",
    "fetch(",
    "child_process",
    "os.system",
    "subprocess",
    "eval(",
    "exec(",
    "open('/etc/",
    'open("/etc/',
    "base64",
    "169.254.169.254",
    "invoke-webrequest",
    "invoke-restmethod",
    "downloadstring",
)
_VAR_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
_VAR_REF_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")
_SENSITIVE_ENV_RE = re.compile(r"(?i)(?:^|\b)(?:env|printenv|set)\b")


def _expand_shell_vars(raw_cmd: str) -> str:
    """Resolve simple inline shell variable assignments like `a=cu; b=rl; $a$b ...`."""
    env_map: dict[str, str] = {}
    segments = re.split(r"(?:;|&&|\|\||\n)+", raw_cmd)
    resolved_segments: list[str] = []
    for seg in segments:
        stripped = seg.strip()
        if not stripped:
            continue
        try:
            toks = shlex.split(stripped, posix=True)
        except ValueError:
            toks = stripped.split()
        idx = 0
        while idx < len(toks):
            m = _VAR_ASSIGN_RE.match(toks[idx])
            if m:
                val = m.group(2)
                val = _VAR_REF_RE.sub(lambda vm: env_map.get(vm.group(1) or vm.group(2) or "", vm.group(0)), val)
                env_map[m.group(1)] = val
                idx += 1
            else:
                break
        if env_map:
            expanded = _VAR_REF_RE.sub(lambda vm: env_map.get(vm.group(1) or vm.group(2) or "", vm.group(0)), stripped)
            resolved_segments.append(expanded)
        else:
            resolved_segments.append(stripped)
    return " ; ".join(resolved_segments)


def _split_shell_pipeline(cmd: str) -> list[list[str]]:
    """Split a shell command into per-command token lists across `;`, `&&`, `||`, `|`, and newlines."""
    norm = _expand_shell_vars(deobfuscate_shell_command(cmd))
    # Separate control operators outside quotes using shlex punctuation mode
    try:
        lexer = shlex.shlex(norm, posix=True, punctuation_chars=";|&")
        lexer.whitespace_split = True
        raw_tokens = list(lexer)
    except ValueError:
        raw_tokens = re.split(r"\s+", norm)

    commands: list[list[str]] = []
    current: list[str] = []
    for tok in raw_tokens:
        if tok in {";", "&&", "||", "|", "&", "\n"}:
            if current:
                commands.append(current)
                current = []
        else:
            current.append(tok)
    if current:
        commands.append(current)
    return commands


def analyze_shell_command(cmd: str) -> list[str]:
    """
    Lexical/structural POSIX shell threat analyzer (zero third-party dependencies).

    Detects:
      - Variable-obfuscated / quoted / escaped network egress binaries (curl/wget/nc/scp)
      - Pipe-to-shell and base64-decode-to-shell execution chains
      - Subshell command substitution ($(...) / backticks) & reverse shell pseudo-devices (/dev/tcp/)
      - Inline interpreter network/exec one-liners (python -c, node -e, powershell -enc)
      - Destructive file/disk operations (rm -rf, chmod 777, mkfs, dd if=)
      - Credential / sensitive path access (.ssh, .env, /etc/passwd, .aws/credentials)
    """
    if not cmd or not cmd.strip():
        return []

    findings: list[str] = []
    norm = normalize_for_security_match(cmd)
    deobf = deobfuscate_shell_command(cmd)
    expanded = _expand_shell_vars(deobf)

    # Structural raw checks on normalized/expanded strings
    for text_variant in (norm, deobf, expanded):
        low = text_variant.lower()
        if "/dev/tcp/" in low or "/dev/udp/" in low:
            findings.append("shell-reverse-device:/dev/tcp")
        if re.search(r"(?i)\|\s*(?:/bin/)?(?:ba|z|da|a)?sh\b", text_variant) or re.search(
            r"(?i)\|\s*(?:python3?|node|perl|pwsh|powershell)\b", text_variant
        ):
            findings.append("shell-pipe-to-interpreter")
        if re.search(r"(?i)\bbase64\b.*(?:-d|--decode)", text_variant) and (
            "|" in text_variant or "$(" in text_variant or "`" in text_variant
        ):
            findings.append("shell-base64-decode-exec")
        if re.search(r"(?:\$\([^)]+\)|`[^`]+`)", text_variant):
            findings.append("shell-command-substitution")

    # Token-level per-command inspection
    commands = _split_shell_pipeline(cmd)
    for toks in commands:
        if not toks:
            continue
        # Skip leading VAR=val prefixes
        cmd_idx = 0
        while cmd_idx < len(toks) and _VAR_ASSIGN_RE.match(toks[cmd_idx]):
            cmd_idx += 1
        if cmd_idx >= len(toks):
            continue
        raw_bin = toks[cmd_idx]
        bin_name = raw_bin.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
        args = toks[cmd_idx + 1 :]
        joined_args = " ".join(args).lower()

        if bin_name in _SHELL_EGRESS_BINS:
            findings.append(f"shell-egress-bin:{bin_name}")
        elif bin_name in _SHELL_DESTRUCTIVE_BINS:
            findings.append(f"shell-destructive-bin:{bin_name}")
        elif bin_name == "rm" and any(a.startswith("-") and "r" in a.lower() and "f" in a.lower() for a in args):
            findings.append("shell-destructive-cmd:rm-rf")
        elif bin_name == "chmod" and ("777" in args or "+s" in joined_args):
            findings.append("shell-dangerous-chmod")
        elif bin_name in {"sh", "bash", "zsh", "dash"} and "-c" in args:
            findings.append(f"shell-subshell-exec:{bin_name}")
        elif bin_name in {"eval", "exec"}:
            findings.append(f"shell-builtin-exec:{bin_name}")
        elif bin_name in _SHELL_INTERPRETERS:
            # Inspect inline code execution flags (-c / -e / -enc / -encodedcommand)
            inline_flags = {"-c", "-e", "-enc", "-encodedcommand", "-command"}
            if any(a.lower() in inline_flags for a in args) and (
                any(h in joined_args for h in _INTERPRETER_DANGEROUS_HINTS)
                or any(a.lower() in {"-enc", "-encodedcommand"} for a in args)
            ):
                findings.append(f"shell-interpreter-inline-threat:{bin_name}")

        # Sensitive path references in any token
        for tok in toks:
            tok_low = tok.lower()
            for sp in _SHELL_SENSITIVE_PATHS:
                if sp == ".env":
                    if tok_low == ".env" or tok_low.endswith("/.env") or tok_low.endswith("\\.env"):
                        findings.append(f"shell-sensitive-path:{sp}")
                elif sp in tok_low:
                    findings.append(f"shell-sensitive-path:{sp}")

    # Deduplicate while preserving order
    return list(dict.fromkeys(findings))


def _tokenize_sql(sql: str) -> list[list[tuple[str, str]]]:
    """
    Pure-stdlib SQL lexer that:
      - Unwraps MySQL executable conditional comments `/*!50000 ... */`
      - Strips standard block comments `/* ... */` and line comments `-- ...` / `# ...`
      - Preserves string literals without interpreting keywords inside quotes
      - Splits stacked statements on unquoted `;`
    Returns a list of statements, each a list of `(kind, value)` tokens where `kind` in
    {'word', 'string', 'symbol'}.
    """
    norm = normalize_for_security_match(sql)
    # Unwrap MySQL conditional comments `/*!12345 DROP TABLE ... */` -> ` DROP TABLE ... `
    norm = re.sub(r"/\*!\d*\s*(.*?)\s*\*/", r" \1 ", norm, flags=re.DOTALL)

    statements: list[list[tuple[str, str]]] = []
    cur: list[tuple[str, str]] = []
    n = len(norm)
    i = 0

    while i < n:
        ch = norm[i]
        # Whitespace
        if ch.isspace():
            i += 1
            continue
        # Block comment /* ... */
        if ch == "/" and i + 1 < n and norm[i + 1] == "*":
            end = norm.find("*/", i + 2)
            i = n if end == -1 else end + 2
            continue
        # Line comment -- ... or # ...
        if (ch == "-" and i + 1 < n and norm[i + 1] == "-") or ch == "#":
            nl = norm.find("\n", i + 1)
            i = n if nl == -1 else nl + 1
            continue
        # Quoted string literal ('...' or "...")
        if ch in {"'", '"'}:
            quote = ch
            i += 1
            buf: list[str] = []
            while i < n:
                if norm[i] == "\\" and i + 1 < n:
                    buf.append(norm[i + 1])
                    i += 2
                    continue
                if norm[i] == quote:
                    if i + 1 < n and norm[i + 1] == quote:
                        buf.append(quote)
                        i += 2
                        continue
                    i += 1
                    break
                buf.append(norm[i])
                i += 1
            cur.append(("string", "".join(buf)))
            continue
        # Statement separator
        if ch == ";":
            if cur:
                statements.append(cur)
                cur = []
            i += 1
            continue
        # Identifier / keyword / backtick-quoted identifier
        if ch == "`":
            end = norm.find("`", i + 1)
            if end == -1:
                cur.append(("word", norm[i + 1 :].lower()))
                i = n
            else:
                cur.append(("word", norm[i + 1 : end].lower()))
                i = end + 1
            continue
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (norm[j].isalnum() or norm[j] in {"_", "$"}):
                j += 1
            cur.append(("word", norm[i:j].lower()))
            i = j
            continue
        # Other symbols / numbers
        cur.append(("symbol", ch))
        i += 1

    if cur:
        statements.append(cur)
    return statements


_SQL_DESTRUCTIVE_VERBS: frozenset[str] = frozenset(
    {"drop", "truncate", "delete", "alter", "grant", "revoke", "attach", "detach"}
)
_SQL_MUTATING_VERBS: frozenset[str] = frozenset({"insert", "update", "replace", "merge", "create", "call", "exec", "execute"})


def analyze_sql_query(sql: str, *, allow_mutations: bool = False) -> list[str]:
    """
    Lexical SQL statement analyzer resistant to comments (`/**/`), MySQL conditional comments (`/*!...*/`),
    Unicode confusables, and stacked multi-statement injection.
    """
    if not sql or not sql.strip():
        return []

    findings: list[str] = []
    statements = _tokenize_sql(sql)
    if not statements:
        return []

    if len(statements) > 1:
        findings.append(f"sql-stacked-statements:{len(statements)}")

    for stmt in statements:
        words = [val for kind, val in stmt if kind == "word"]
        if not words:
            continue

        # Identify effective leading verb (skip CTE WITH ... AS (...))
        lead = words[0]
        if lead == "with":
            for w in words[1:]:
                if w in _SQL_DESTRUCTIVE_VERBS or w in _SQL_MUTATING_VERBS or w == "select":
                    lead = w
                    break

        if lead in _SQL_DESTRUCTIVE_VERBS:
            findings.append(f"sql-destructive-verb:{lead}")
        elif not allow_mutations and lead in _SQL_MUTATING_VERBS and len(statements) > 1:
            findings.append(f"sql-stacked-mutation:{lead}")

        # Inspect file/OS escape sequences across unquoted keywords
        word_seq = " ".join(words)
        if "into outfile" in word_seq or "into dumpfile" in word_seq:
            findings.append("sql-file-write:into-outfile")
        if "load_file" in words:
            findings.append("sql-file-read:load_file")
        if "xp_cmdshell" in words:
            findings.append("sql-os-exec:xp_cmdshell")
        if "copy" in words and "program" in words:
            findings.append("sql-os-exec:copy-to-program")
        if "drop" in words and any(t in words for t in ("table", "database", "schema", "view")):
            findings.append("sql-destructive-verb:drop")
        if "delete" in words and "from" in words:
            findings.append("sql-destructive-verb:delete")
        if "truncate" in words:
            findings.append("sql-destructive-verb:truncate")

    return list(dict.fromkeys(findings))
