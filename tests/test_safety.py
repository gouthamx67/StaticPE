from __future__ import annotations

import ast
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent / "src" / "staticpe"

FORBIDDEN_EXECUTION_MODULES = {"subprocess", "ctypes"}
FORBIDDEN_EXECUTION_CALLS = {
    "system",
    "popen",
    "Popen",
    "execv",
    "execve",
    "execl",
    "execle",
    "execlp",
    "execvp",
    "posix_spawn",
    "posix_spawnp",
    "eval",
    "exec",
}
FORBIDDEN_NETWORK_MODULES = {
    "socket",
    "requests",
    "httpx",
    "http.client",
    "ftplib",
    "telnetlib",
    "urllib.request",
    "urllib.error",
    "aiohttp",
}


def _imports(tree: ast.AST) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
    return found


def _call_names(tree: ast.AST) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name):
            found.add(func.id)
        elif isinstance(func, ast.Attribute):
            found.add(func.attr)
    return found


def _module_root(name: str) -> str:
    return name.split(".", 1)[0]


def test_no_execution_primitives_in_product_code() -> None:
    for path in SRC.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        imports = _imports(tree)
        calls = _call_names(tree)
        assert not (imports & FORBIDDEN_EXECUTION_MODULES), f"execution import in {path}"
        assert not (calls & FORBIDDEN_EXECUTION_CALLS), f"execution call in {path}"


def test_no_network_primitives_in_product_code() -> None:
    for path in SRC.rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        imports = _imports(tree)
        forbidden_roots = {"socket", "requests", "httpx", "ftplib", "telnetlib", "aiohttp", "http"}
        assert not ({_module_root(name) for name in imports} & forbidden_roots), (
            f"network import in {path}"
        )
        assert "urllib.request" not in imports, f"network import urllib.request in {path}"
        assert "urllib.error" not in imports, f"network import urllib.error in {path}"


def test_no_api_key_or_network_configuration() -> None:
    for path in SRC.rglob("*.py"):
        text = path.read_text(encoding="utf-8").lower()
        for marker in ("api_key", "apikey", "authorization:", "bearer "):
            assert marker not in text, f"{marker} found in {path}"
