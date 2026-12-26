import ast
from bisect import bisect_left
from collections import Counter
from itertools import islice

from ..models import Finding, ScanResult
from .diff import MAX_FILES, FileReader, file_changes

DYNAMIC = {"builtins.eval": "Use of eval()", "builtins.exec": "Use of exec()"}
SUBPROCESS = frozenset({"run", "Popen", "call", "check_call", "check_output"})


def import_names(tree: ast.Module) -> dict[str, str]:
    names = {"eval": "builtins.eval", "exec": "builtins.exec"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in {"subprocess", "builtins"}:
                    names[alias.asname or alias.name] = alias.name
        elif (
            isinstance(node, ast.ImportFrom)
            and node.level == 0
            and node.module in {"subprocess", "builtins"}
        ):
            for alias in node.names:
                names[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return names


def classify_call(call: ast.Call, names: dict[str, str]) -> str | None:
    target = call.func
    if isinstance(target, ast.Name):
        qualified = names.get(target.id, "")
    elif isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name):
        qualified = f"{names.get(target.value.id, '')}.{target.attr}"
    else:
        return None

    if qualified in DYNAMIC:
        return DYNAMIC[qualified]

    if (
        qualified.startswith("subprocess.")
        and qualified.split(".", 1)[1] in SUBPROCESS
        and any(
            kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
            for kw in call.keywords
        )
    ):
        return "Use of subprocess with shell=True"
    return None


class SastScanner:
    def __init__(self, read_file: FileReader | None = None):
        self.read_file = read_file

    def scan(self, diff: str) -> ScanResult:
        counts: Counter[str] = Counter()
        skipped = 0
        changes = (
            change
            for change in file_changes(diff)
            if change.path.endswith(".py") and change.added_lines
        )
        for change in islice(changes, MAX_FILES):
            source = change.read(self.read_file)
            if source is None:
                skipped += 1
                continue
            try:
                tree = ast.parse(source.removeprefix("\ufeff"))
            except (SyntaxError, ValueError, RecursionError):
                skipped += 1
                continue

            names = import_names(tree)
            for call in ast.walk(tree):
                if not isinstance(call, ast.Call):
                    continue
                index = bisect_left(change.added_lines, call.lineno)
                if index < len(change.added_lines) and change.added_lines[index] <= call.end_lineno:
                    label = classify_call(call, names)
                    if label is not None:
                        counts[label] += 1

        notes = []
        if skipped:
            notes.append(f"{skipped} Python file(s) could not be read or parsed")
        if next(changes, None) is not None:
            notes.append(f"Python scan limited to {MAX_FILES} files")
        return ScanResult(
            "SAST",
            tuple(Finding(label, count) for label, count in counts.items()),
            tuple(notes),
        )
