"""SIFT tool wrappers exposed via MCP.

Each function returns a `ToolResult` and never receives a raw filesystem
path from the agent. The agent passes a *registered artifact name*
(relative to the evidence vault); the wrapper resolves it through the
vault, copies it to a read-only scratch path, and runs the binary.
"""

from donoharm.tools.dfir import (
    fls,
    icat,
    mmls,
    fsstat,
    log2timeline,
    psort,
    volatility,
    yara_scan,
    strings_scan,
    file_type,
    exiftool_meta,
    sha256_check,
)

__all__ = [
    "fls",
    "icat",
    "mmls",
    "fsstat",
    "log2timeline",
    "psort",
    "volatility",
    "yara_scan",
    "strings_scan",
    "file_type",
    "exiftool_meta",
    "sha256_check",
]
