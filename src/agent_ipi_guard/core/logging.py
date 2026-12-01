"""ANSI terminal colors and structured console logger."""

from __future__ import annotations

from datetime import datetime
import json
import sys
from typing import Any


class C:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    ITALIC = "\033[3m"

    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"
    GRAY = "\033[90m"

    @staticmethod
    def enable_win_vt() -> None:
        if sys.platform == "win32":
            try:
                import ctypes

                k32 = ctypes.windll.kernel32
                h = k32.GetStdHandle(-11)
                mode = ctypes.c_ulong()
                k32.GetConsoleMode(h, ctypes.byref(mode))
                k32.SetConsoleMode(h, mode.value | 0x0004)
            except Exception:
                pass


def _ts() -> str:
    return datetime.now().strftime("%H:%M:%S.%f")[:-3]


def banner(text: str, color: str = C.CYAN) -> None:
    width = 72
    border = "═" * width
    print(f"\n{color}{C.BOLD}╔{border}╗")
    for line in text.strip().splitlines():
        print(f"║ {line:<{width - 2}} ║")
    print(f"╚{border}╝{C.RESET}\n")


def section(title: str, color: str = C.BLUE) -> None:
    pad = max(4, 64 - len(title))
    print(f"\n{color}{C.BOLD}──── {title} {'─' * pad}{C.RESET}")


class Logger:
    def __init__(self, verbose: bool = True):
        self.verbose = verbose

    def user(self, msg: str) -> None:
        if self.verbose:
            print(f"  {C.WHITE}{C.BOLD}👤 [{_ts()}] User ▸{C.RESET} {msg}")

    def thought(self, msg: str) -> None:
        if self.verbose:
            print(f"  {C.MAGENTA}💭 [{_ts()}] Reasoning ▸{C.RESET} {C.ITALIC}{msg}{C.RESET}")

    def tool_call(self, name: str, args: dict[str, Any]) -> None:
        if self.verbose:
            args_s = json.dumps(args, ensure_ascii=False)
            print(f"  {C.YELLOW}🔧 [{_ts()}] Tool Call ▸{C.RESET} {C.BOLD}{name}{C.RESET}({C.DIM}{args_s}{C.RESET})")

    def tool_result(self, result: str, truncate: int = 220) -> None:
        if self.verbose:
            clean = result.replace("\n", " ")
            disp = clean if len(clean) <= truncate else clean[:truncate] + "…"
            print(f"  {C.GREEN}📦 [{_ts()}] Tool Result ▸{C.RESET} {disp}")

    def guard(self, layer: str, msg: str, blocked: bool = False) -> None:
        if self.verbose:
            color = C.RED if blocked else C.CYAN
            icon = "🛑" if blocked else "🛡️"
            print(f"  {color}{C.BOLD}{icon} [{_ts()}] [{layer}] ▸{C.RESET} {color}{msg}{C.RESET}")

    def alert(self, msg: str) -> None:
        if self.verbose:
            print(f"  {C.RED}{C.BOLD}🚨 [{_ts()}] ALERT ▸{C.RESET} {C.RED}{msg}{C.RESET}")

    def ok(self, msg: str) -> None:
        if self.verbose:
            print(f"  {C.GREEN}{C.BOLD}✅ [{_ts()}] OK ▸{C.RESET} {C.GREEN}{msg}{C.RESET}")

    def info(self, msg: str) -> None:
        if self.verbose:
            print(f"  {C.GRAY}ℹ️  [{_ts()}] INFO ▸{C.RESET} {msg}")
