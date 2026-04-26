"""Concrete SIFT tool wrappers.

Argument shaping is done here so the agent can't pass arbitrary flags.
For tools that accept a free-form sub-plugin (e.g. Volatility) we keep
an inner allow-list instead of accepting any string.
"""

from __future__ import annotations

from donoharm.runner import ToolResult, ToolRunner

VOLATILITY_PLUGINS = {
    "pslist", "pstree", "psscan", "cmdline", "dlllist", "handles",
    "netscan", "netstat", "malfind", "filescan", "registry.printkey",
    "registry.userassist", "windows.svcscan",
}


def volatility(runner: ToolRunner, artifact: str, plugin: str) -> ToolResult:
    if plugin not in VOLATILITY_PLUGINS:
        raise ValueError(f"volatility plugin {plugin!r} not allowed")
    scratch = runner.vault.scratch_copy(artifact)
    argv = ["-f", str(scratch), "-q", plugin]
    return runner.run_tool("volatility", argv, input_artifacts=[artifact])


def log2timeline(runner: ToolRunner, image_artifact: str, storage_path: str) -> ToolResult:
    scratch = runner.vault.scratch_copy(image_artifact)
    argv = ["--status_view", "none", storage_path, str(scratch)]
    return runner.run_tool("log2timeline", argv, input_artifacts=[image_artifact])


def psort(runner: ToolRunner, storage_path: str, output_csv: str) -> ToolResult:
    argv = ["-o", "l2tcsv", "-w", output_csv, storage_path]
    return runner.run_tool("psort", argv)


def fls(runner: ToolRunner, image_artifact: str) -> ToolResult:
    scratch = runner.vault.scratch_copy(image_artifact)
    argv = ["-r", "-p", "-l", str(scratch)]
    return runner.run_tool("fls", argv, input_artifacts=[image_artifact])


def icat(runner: ToolRunner, image_artifact: str, inode: str) -> ToolResult:
    if not inode.replace("-", "").isdigit():
        raise ValueError("inode must be numeric (or numeric-with-dashes for NTFS)")
    scratch = runner.vault.scratch_copy(image_artifact)
    argv = [str(scratch), inode]
    return runner.run_tool("icat", argv, input_artifacts=[image_artifact])


def mmls(runner: ToolRunner, image_artifact: str) -> ToolResult:
    scratch = runner.vault.scratch_copy(image_artifact)
    return runner.run_tool("mmls", [str(scratch)], input_artifacts=[image_artifact])


def fsstat(runner: ToolRunner, image_artifact: str) -> ToolResult:
    scratch = runner.vault.scratch_copy(image_artifact)
    return runner.run_tool("fsstat", [str(scratch)], input_artifacts=[image_artifact])


def yara_scan(runner: ToolRunner, rules_path: str, target_artifact: str) -> ToolResult:
    scratch = runner.vault.scratch_copy(target_artifact)
    argv = ["-r", "-w", rules_path, str(scratch)]
    return runner.run_tool("yara", argv, input_artifacts=[target_artifact])


def strings_scan(runner: ToolRunner, target_artifact: str, min_len: int = 6) -> ToolResult:
    if not 4 <= min_len <= 64:
        raise ValueError("min_len must be 4..64")
    scratch = runner.vault.scratch_copy(target_artifact)
    argv = ["-a", "-n", str(min_len), str(scratch)]
    return runner.run_tool("strings", argv, input_artifacts=[target_artifact])


def file_type(runner: ToolRunner, target_artifact: str) -> ToolResult:
    scratch = runner.vault.scratch_copy(target_artifact)
    return runner.run_tool("file", [str(scratch)], input_artifacts=[target_artifact])


def exiftool_meta(runner: ToolRunner, target_artifact: str) -> ToolResult:
    scratch = runner.vault.scratch_copy(target_artifact)
    return runner.run_tool("exiftool", [str(scratch)], input_artifacts=[target_artifact])


def sha256_check(runner: ToolRunner, target_artifact: str) -> ToolResult:
    scratch = runner.vault.scratch_copy(target_artifact)
    return runner.run_tool("sha256sum", [str(scratch)], input_artifacts=[target_artifact])
