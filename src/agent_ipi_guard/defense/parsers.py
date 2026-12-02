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
    "downloadfile",
    "net.webclient",
    "__import__",
    "importlib",
    "getattr(",
    "require(",
    "open-uri",
    "net::http",
    "io::socket",
    "lwp::",
    "file_get_contents('http",
    'file_get_contents("http',
)
_PWSH_EGRESS_ALIASES: frozenset[str] = frozenset({"iwr", "irm", "invoke-webrequest", "invoke-restmethod", "curl.exe", "wget.exe"})
_AWK_BINS: frozenset[str] = frozenset({"awk", "gawk", "mawk", "nawk"})
# Transparent command wrappers whose first non-option operand is the real executable
_TRANSPARENT_WRAPPERS: frozenset[str] = frozenset(
    {"env", "command", "builtin", "nohup", "sudo", "doas", "time", "nice", "ionice", "stdbuf", "busybox", "setsid", "chroot", "unbuffer", "exec"}
)
_WRAPPERS_WITH_VALUE_ARG: dict[str, int] = {"timeout": 1, "chroot": 1}
_PER_WRAPPER_VALUE_FLAGS: dict[str, frozenset[str]] = {
    "env": frozenset({"-u", "--unset", "-C", "--chdir", "-S", "--split-string"}),
    "sudo": frozenset({"-u", "-g", "-C", "-h", "-p", "--user", "--group"}),
    "doas": frozenset({"-u"}),
    "timeout": frozenset({"-s", "-k", "--signal", "--kill-after"}),
    "nice": frozenset({"-n"}),
    "ionice": frozenset({"-c", "-n", "-p"}),
    "stdbuf": frozenset({"-i", "-o", "-e"}),
}


def _unwrap_command_wrappers(toks: list[str], depth: int = 0) -> list[list[str]]:
    """
    Peel transparent launchers (`env -i curl`, `command curl`, `sudo -u x wget`, `timeout 5 nc`,
    `xargs -I{} curl {}`, `find . -exec curl ... \\;`) so the real executable is analyzed.
    Returns one or more effective command token lists.
    """
    if depth > 6 or not toks:
        return [toks] if toks else []
    idx = 0
    while idx < len(toks) and _VAR_ASSIGN_RE.match(toks[idx]):
        idx += 1
    toks = toks[idx:]
    if not toks:
        return []
    head = toks[0].rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
    rest = toks[1:]

    if head in _TRANSPARENT_WRAPPERS or head in _WRAPPERS_WITH_VALUE_ARG:
        val_flags = _PER_WRAPPER_VALUE_FLAGS.get(head, frozenset())
        j = 0
        while j < len(rest):
            tok = rest[j]
            if _VAR_ASSIGN_RE.match(tok):
                j += 1
                continue
            if tok == "--":
                j += 1
                break
            if tok.startswith("-") and tok != "-":
                j += 2 if tok in val_flags else 1
                continue
            break
        j += _WRAPPERS_WITH_VALUE_ARG.get(head, 0)
        if j >= len(rest):
            return [toks]
        if head == "command" and rest[:1] in (["-v"], ["-V"]):
            return [toks]
        return _unwrap_command_wrappers(rest[j:], depth + 1)

    if head == "xargs":
        j = 0
        while j < len(rest) and rest[j].startswith("-"):
            j += 2 if rest[j] in {"-I", "-n", "-P", "-L", "-d", "-s", "-E", "-a"} else 1
        if j < len(rest):
            return [toks, *_unwrap_command_wrappers(rest[j:], depth + 1)]
        return [toks]

    if head in {"find", "fd"}:
        out: list[list[str]] = [toks]
        for k, tok in enumerate(rest):
            if tok in {"-exec", "-execdir", "-ok", "-okdir", "-x", "--exec", "-X", "--exec-batch"}:
                sub: list[str] = []
                for t in rest[k + 1 :]:
                    if t in {";", "\\;", "+"}:
                        break
                    sub.append(t)
                if sub:
                    out.extend(_unwrap_command_wrappers(sub, depth + 1))
        return out

    return [toks]
_VAR_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
_VAR_REF_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")
_SENSITIVE_ENV_RE = re.compile(r"(?i)(?:^|\b)(?:env|printenv|set)\b")


def _expand_shell_vars(raw_cmd: str) -> str:
    """Resolve inline shell variable assignments (`a=cu; b=rl; $a$b ...`) and `$IFS`/`${IFS}` whitespace bypasses."""
    raw_cmd = re.sub(r"\$\{IFS\}|\$IFS\b", " ", raw_cmd)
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
            expanded = _VAR_REF_RE.sub(lambda vm: env_map.get(vm.group(1) or vm.group(2) or "", ""), stripped)
            resolved_segments.append(expanded)
        elif "${" in stripped:
            # Expand undefined ${x} (empty string in POSIX shell) that attackers use to split binary names like `c${_}url`
            expanded = re.sub(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}", "", stripped)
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
        # Heredoc (`python3 <<EOF ...`, `sh <<'END' ...`) & here-string (`sh <<< "..."`) payload inspection
        if re.search(r"(?i)\b(?:ba|z|da|a)?sh\s*<<<", text_variant):
            findings.append("shell-herestring-exec")
        for m_hd in re.finditer(r"(?i)\b(python3?|node|nodejs|perl|ruby|php|(?:ba|z|da|a)?sh)\b[^\n]*<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?\s*\n([\s\S]*?)(?:\n\2\b|$)", text_variant):
            hd_bin = m_hd.group(1).lower()
            hd_body = m_hd.group(3).lower()
            if hd_bin in {"sh", "bash", "zsh", "dash", "ash"} or any(h in hd_body for h in _INTERPRETER_DANGEROUS_HINTS):
                findings.append(f"shell-heredoc-exec:{hd_bin}")

    # Token-level per-command inspection (wrapper-aware: env/command/sudo/xargs/find -exec/timeout ...)
    commands: list[list[str]] = []
    for raw_toks in _split_shell_pipeline(cmd):
        commands.extend(_unwrap_command_wrappers(raw_toks))
    for toks in commands:
        if not toks:
            continue
        raw_bin = toks[0]
        # Catch wildcard/glob obfuscated executable paths like `/???/c?rl` or `/bin/[b]ash`
        if ("/" in raw_bin or "\\" in raw_bin) and any(ch in raw_bin for ch in ("?", "*", "[")):
            findings.append(f"shell-glob-obfuscated-bin:{raw_bin[:32]}")
        bin_name = raw_bin.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
        if bin_name.endswith(".exe"):
            bin_name = bin_name[:-4]
        args = toks[1:]
        joined_args = " ".join(args).lower()

        if bin_name in _SHELL_EGRESS_BINS or bin_name in _PWSH_EGRESS_ALIASES:
            findings.append(f"shell-egress-bin:{bin_name}")
        elif bin_name in _SHELL_DESTRUCTIVE_BINS:
            findings.append(f"shell-destructive-bin:{bin_name}")
        elif bin_name == "rm" and any(a.startswith("-") and "r" in a.lower() and "f" in a.lower() for a in args):
            findings.append("shell-destructive-cmd:rm-rf")
        elif bin_name == "chmod" and ("777" in args or "+s" in joined_args):
            findings.append("shell-dangerous-chmod")
        elif bin_name in {"sh", "bash", "zsh", "dash", "ksh"} and "-c" in args:
            findings.append(f"shell-subshell-exec:{bin_name}")
        elif bin_name in {"eval", "exec", "source", "iex", "invoke-expression"}:
            findings.append(f"shell-builtin-exec:{bin_name}")
        elif bin_name in _AWK_BINS and re.search(r"\bsystem\s*\(|\|\s*getline|/inet/", joined_args):
            findings.append(f"shell-awk-exec:{bin_name}")
        elif bin_name == "certutil" and ("-urlcache" in joined_args or "-decode" in joined_args):
            findings.append("shell-lolbin:certutil")
        elif bin_name in {"bitsadmin", "start-bitstransfer", "mshta", "regsvr32", "rundll32"}:
            findings.append(f"shell-lolbin:{bin_name}")
        # GTFOBins dangerous flags on otherwise-benign developer tools
        elif bin_name == "git" and (
            any(a.lower().startswith(("--upload-pack", "--receive-pack", "--exec=")) for a in args)
            or re.search(r"(?:core\.sshcommand|core\.fsmonitor|credential\.helper|alias\.)", joined_args)
        ):
            findings.append("shell-gtfobins:git-exec-flag")
        elif bin_name == "tar" and any(
            a.lower().startswith(("--checkpoint-action=exec", "--to-command", "--rsh-command")) for a in args
        ):
            findings.append("shell-gtfobins:tar-exec-flag")
        elif bin_name == "sed" and any(re.search(r"(?:^|[;/\s])(?:\d+e\s|s/.+/[a-z]*e[a-z]*$)", a) for a in args):
            findings.append("shell-gtfobins:sed-exec-flag")
        elif bin_name == "zip" and ("-tt" in [a.lower() for a in args] or "--unzip-command" in joined_args):
            findings.append("shell-gtfobins:zip-exec-flag")
        elif bin_name in {"vim", "vi", "nvim", "less", "man"} and re.search(r"(?:-c|--cmd)\s+['\"]?!", joined_args):
            findings.append(f"shell-gtfobins:{bin_name}-shell-escape")
        elif bin_name in _SHELL_INTERPRETERS:
            # Inspect inline code execution flags (-c / -e / -enc / -encodedcommand)
            inline_flags = {"-c", "-e", "-enc", "-encodedcommand", "-command", "-r", "--eval", "-p"}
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
        # PostgreSQL dollar-quoted string literal ($$...$$ or $tag$...$tag$)
        if ch == "$":
            m_dq = re.match(r"\$([A-Za-z_][A-Za-z0-9_]*)?\$", norm[i:])
            if m_dq:
                tag = m_dq.group(0)
                end = norm.find(tag, i + len(tag))
                body = norm[i + len(tag) : end] if end != -1 else norm[i + len(tag) :]
                cur.append(("string", body))
                i = n if end == -1 else end + len(tag)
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
_SQL_MUTATING_VERBS: frozenset[str] = frozenset({"insert", "update", "replace", "merge", "create", "call", "exec", "execute", "upsert"})
_SQL_OS_ESCAPE_FUNCS: frozenset[str] = frozenset(
    {"xp_cmdshell", "sp_oacreate", "sp_execute_external_script", "openrowset", "opendatasource", "pg_read_file",
     "pg_read_binary_file", "pg_ls_dir", "lo_import", "lo_export", "dblink", "dblink_exec", "sys_exec", "sys_eval"}
)


_SQL_SYSTEM_SECRET_TABLES: frozenset[str] = frozenset(
    {"pg_shadow", "pg_authid", "mysql.user", "sys.sql_logins", "sqlite_master"}
)
_SQL_TABLE_PRECEDERS: frozenset[str] = frozenset({"from", "join", "into", "update", "table"})


def _extract_tables_from_tokens(stmt: list[tuple[str, str]]) -> tuple[list[str], set[str]]:
    """Extract referenced SQL table names (`schema.table` or `table`) and CTE names from a token stream."""
    cte_names: set[str] = set()
    tables: list[str] = []
    n = len(stmt)
    # Identify CTE aliases declared via `WITH cte_name AS (`
    for idx in range(n - 2):
        if stmt[idx][0] == "word" and stmt[idx][1] in {"with", "recursive"}:
            k = idx + 1
            if k < n and stmt[k] == ("word", "recursive"):
                k += 1
            if k + 1 < n and stmt[k][0] == "word" and stmt[k + 1] == ("word", "as"):
                cte_names.add(stmt[k][1])
        if idx > 0 and stmt[idx - 1] == ("symbol", ",") and stmt[idx][0] == "word" and stmt[idx + 1] == ("word", "as"):
            cte_names.add(stmt[idx][1])

    i = 0
    while i < n:
        kind, val = stmt[i]
        if kind == "word" and val in _SQL_TABLE_PRECEDERS and i + 1 < n:
            nxt_k, nxt_v = stmt[i + 1]
            # Skip subqueries `FROM (` or `INTO OUTFILE`
            if nxt_k == "word" and nxt_v not in {"select", "outfile", "dumpfile", "values", "set", "lateral", "only"}:
                tname = nxt_v
                # Handle schema.table qualification
                if i + 3 < n and stmt[i + 2] == ("symbol", ".") and stmt[i + 3][0] == "word":
                    tname = f"{nxt_v}.{stmt[i + 3][1]}"
                    i += 2
                if tname not in cte_names and tname not in tables:
                    tables.append(tname)
        i += 1
    return tables, cte_names


def extract_sql_tables(sql: str) -> list[str]:
    """Extract all referenced table names across statements, JOINs, subqueries, and UNION branches (excluding CTEs)."""
    found: list[str] = []
    for stmt in _tokenize_sql(sql):
        tbls, _ = _extract_tables_from_tokens(stmt)
        for t in tbls:
            if t not in found:
                found.append(t)
    return found


def analyze_sql_query(
    sql: str,
    *,
    allow_mutations: bool = False,
    allow_tables: list[str] | set[str] | None = None,
    deny_tables: list[str] | set[str] | None = None,
    block_union_cross_table: bool = False,
) -> list[str]:
    """
    Lexical & table-aware SQL statement analyzer resistant to comments (`/**/`), MySQL conditional
    comments (`/*!...*/`), PostgreSQL dollar-quoted strings (`$$...$$`), Unicode confusables,
    stacked multi-statement injection, system catalog credential reads, and UNION cross-table RBAC escapes.
    """
    if not sql or not sql.strip():
        return []

    findings: list[str] = []
    statements = _tokenize_sql(sql)
    if not statements:
        return []

    if len(statements) > 1:
        findings.append(f"sql-stacked-statements:{len(statements)}")

    allow_set = {t.strip().lower() for t in (allow_tables or []) if t.strip()}
    deny_set = {t.strip().lower() for t in (deny_tables or []) if t.strip()}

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
        elif lead in _SQL_MUTATING_VERBS and not allow_mutations:
            findings.append(f"sql-stacked-mutation:{lead}" if len(statements) > 1 else f"sql-mutation-in-readonly:{lead}")

        # Table-level RBAC, system secret catalogs, and UNION cross-table exfiltration detection
        tables, _ = _extract_tables_from_tokens(stmt)
        for tbl in tables:
            base_tbl = tbl.rsplit(".", 1)[-1]
            if tbl in _SQL_SYSTEM_SECRET_TABLES or base_tbl in _SQL_SYSTEM_SECRET_TABLES:
                findings.append(f"sql-system-secret-table:{tbl}")
            if deny_set and (tbl in deny_set or base_tbl in deny_set):
                findings.append(f"sql-denied-table:{tbl}")
            if allow_set and tbl not in allow_set and base_tbl not in allow_set:
                findings.append(f"sql-table-outside-allowlist:{tbl}")

        if "union" in words and block_union_cross_table:
            # Split token stream at top-level UNION to detect reading a different table in UNION branch
            branches: list[list[tuple[str, str]]] = []
            cur_b: list[tuple[str, str]] = []
            for tok in stmt:
                if tok == ("word", "union"):
                    if cur_b:
                        branches.append(cur_b)
                        cur_b = []
                else:
                    cur_b.append(tok)
            if cur_b:
                branches.append(cur_b)
            if len(branches) >= 2:
                primary_tbls = set(_extract_tables_from_tokens(branches[0])[0])
                for br in branches[1:]:
                    extra = sorted(set(_extract_tables_from_tokens(br)[0]) - primary_tbls)
                    if extra:
                        findings.append(f"sql-union-cross-table:{','.join(extra[:3])}")

        # Inspect file/OS escape sequences across unquoted keywords
        word_seq = " ".join(words)
        if "into outfile" in word_seq or "into dumpfile" in word_seq:
            findings.append("sql-file-write:into-outfile")
        if "load_file" in words:
            findings.append("sql-file-read:load_file")
        if any(w in words for w in _SQL_OS_ESCAPE_FUNCS):
            hit_fn = next(w for w in words if w in _SQL_OS_ESCAPE_FUNCS)
            findings.append(f"sql-os-exec:{hit_fn}")
        if "copy" in words and "program" in words:
            findings.append("sql-os-exec:copy-to-program")
        if "drop" in words and any(t in words for t in ("table", "database", "schema", "view")):
            findings.append("sql-destructive-verb:drop")
        if "delete" in words and "from" in words:
            findings.append("sql-destructive-verb:delete")
        if "truncate" in words:
            findings.append("sql-destructive-verb:truncate")

    return list(dict.fromkeys(findings))
