#!/usr/bin/env node
/**
 * Thin zero-dependency Node.js launcher for `npx agent-ipi-guard <cmd> ...`.
 * Transparently resolves the fastest available local runtime (ipi-guard -> uvx -> python -m)
 * while forwarding stdio cleanly so Claude Desktop / Cursor / VS Code mcp.json configs work out of the box.
 */

import { spawn, spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import path from "node:path";

const args = process.argv.slice(2);

function commandExists(cmd, probeArgs = ["--version"]) {
  const res = spawnSync(cmd, probeArgs, { stdio: "ignore", shell: false });
  return res.status === 0;
}

function resolveRuntime() {
  if (commandExists("ipi-guard", ["--version"])) {
    return { cmd: "ipi-guard", prefix: [] };
  }
  const localVenvBins = [
    path.join(process.cwd(), ".venv", "Scripts", "ipi-guard.exe"),
    path.join(process.cwd(), ".venv", "bin", "ipi-guard"),
  ];
  for (const candidate of localVenvBins) {
    if (existsSync(candidate) && commandExists(candidate, ["--version"])) {
      return { cmd: candidate, prefix: [] };
    }
  }
  for (const py of ["python3", "python"]) {
    const check = spawnSync(py, ["-c", "import agent_ipi_guard"], { stdio: "ignore", shell: false });
    if (check.status === 0) {
      return { cmd: py, prefix: ["-m", "agent_ipi_guard.cli"] };
    }
  }
  if (commandExists("uvx", ["--version"])) {
    return { cmd: "uvx", prefix: ["--from", "agent-ipi-guard", "ipi-guard"] };
  }
  return null;
}

const runtime = resolveRuntime();
if (!runtime) {
  process.stderr.write(
    [
      "[agent-ipi-guard] No Python runtime with `agent-ipi-guard` or `uvx` found.",
      "Install in one command:",
      "  pip install agent-ipi-guard   (zero core dependencies)",
      "  # or install uv: https://docs.astral.sh/uv/  and re-run `npx agent-ipi-guard`",
      "",
    ].join("\n"),
  );
  process.exit(1);
}

const child = spawn(runtime.cmd, [...runtime.prefix, ...args], {
  stdio: "inherit",
  shell: false,
  env: process.env,
});

for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, () => {
    if (!child.killed) {
      child.kill(sig);
    }
  });
}

child.on("exit", (code, signal) => {
  if (signal) {
    process.kill(process.pid, signal);
  }
  process.exit(code ?? 0);
});
