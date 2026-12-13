"""Source anchor helpers from vstack (MIT); see NOTICE and LICENSE."""

import ast
import re
from pathlib import Path

HEADER = ["state_field", "site", "kind", "status", "model_operator", "reason", "quoted_code"]
SITE = re.compile(r"(.+):([1-9][0-9]*)@([^\s@]+)$")


def normalized(text):
    return " ".join(text.split())


def under_root(root, name):
    path = Path(name)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError("path must be relative and stay under source root")
    resolved = (root / path).resolve()
    if not resolved.is_relative_to(root):
        raise ValueError("path resolves outside source root")
    return resolved


def attribute_writes(tree, fields):
    """Return (attribute, line) sites; unpacking targets may contain attributes."""
    sites = set()

    def target(node):
        if isinstance(node, ast.Attribute) and node.attr in fields:
            sites.add((node.attr, node.lineno))
        elif isinstance(node, (ast.Tuple, ast.List)):
            for item in node.elts:
                target(item)
        elif isinstance(node, ast.Starred):
            target(node.value)

    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.Delete)):
            for item in node.targets:
                target(item)
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
            target(node.target)
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "setattr"
            and len(node.args) >= 2
            and isinstance(node.args[1], ast.Constant)
            and isinstance(node.args[1].value, str)
            and node.args[1].value in fields
        ):
            sites.add((node.args[1].value, node.lineno))
    return sites
