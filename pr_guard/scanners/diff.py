import ast
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field

HUNK = re.compile(r"^@@ -\d{1,10}(?:,\d{1,10})? \+(\d{1,10})(?:,(\d{1,10}))? @@")
FileReader = Callable[[str], str | None]
MAX_FILES = 30


def additions(diff: str) -> Iterator[str]:
    """Yield added content without scanning file headers or deleted lines."""
    in_hunk = False
    for line in diff.split("\n"):
        if line.startswith("diff --git "):
            in_hunk = False
        elif HUNK.match(line):
            in_hunk = True
        elif in_hunk and line.startswith("+"):
            yield line[1:]


@dataclass
class FileChange:
    path: str
    new_file: bool
    added_lines: list[int] = field(default_factory=list)
    new_contents: list[str] = field(default_factory=list)
    complete: bool = True

    def read(self, reader: FileReader | None) -> str | None:
        if self.new_file and self.complete:
            return "\n".join(self.new_contents)
        return reader(self.path) if reader else None


def destination(header: str) -> str | None:
    value = header.removesuffix("\r").split("\t", 1)[0]
    if value.startswith('"'):
        try:
            value = ast.literal_eval("b" + value).decode("utf-8")
        except (SyntaxError, ValueError, AttributeError):
            return None
    if not value.startswith("b/"):
        return None
    path = value[2:]
    if not path or any(part in {"", ".", ".."} for part in path.split("/")):
        return None
    return path


def file_changes(diff: str) -> Iterator[FileChange]:
    """Read destination paths and added line numbers from text patches."""
    change = None
    in_header = False
    new_file = False
    line_number = remaining = 0
    for line in diff.split("\n"):
        if line.startswith("diff --git "):
            if change is not None:
                change.complete &= remaining == 0
                yield change
            change, in_header, new_file = None, True, False
            remaining = 0
        elif in_header and line.startswith("--- "):
            new_file = line[4:].rstrip("\r") == "/dev/null"
        elif in_header and line.startswith("+++ "):
            path = destination(line[4:])
            if path is not None:
                change = FileChange(path, new_file)
            in_header = False
        elif change is not None:
            hunk = HUNK.match(line)
            if hunk:
                line_number = int(hunk[1])
                change.complete &= remaining == 0 and line_number == len(change.new_contents) + 1
                remaining = int(hunk[2]) if hunk[2] is not None else 1
            elif remaining and line.startswith((" ", "+")):
                if line.startswith("+"):
                    change.added_lines.append(line_number)
                if change.new_file:
                    change.new_contents.append(line[1:])
                remaining -= 1
                line_number += 1
    if change is not None:
        change.complete &= remaining == 0
        yield change
