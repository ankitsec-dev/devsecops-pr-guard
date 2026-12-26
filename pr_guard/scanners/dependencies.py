import json
import re
import tomllib
from itertools import islice

import requests

from ..models import Finding, ScanResult
from .diff import MAX_FILES, FileReader, file_changes
from .osv import OsvClient, Package

SUPPORTED = frozenset(
    {
        "pyproject.toml",
        "poetry.lock",
        "uv.lock",
        "Pipfile.lock",
        "package.json",
        "package-lock.json",
        "npm-shrinkwrap.json",
        "Cargo.lock",
    }
)
UNSUPPORTED = frozenset(
    {
        "Pipfile",
        "pnpm-lock.yaml",
        "yarn.lock",
        "go.mod",
        "go.sum",
        "Cargo.toml",
        "pom.xml",
        "Gemfile",
        "Gemfile.lock",
        "composer.json",
        "composer.lock",
    }
)
REQUIREMENTS = re.compile(r"requirements[^/]*\.txt", re.IGNORECASE)
NAME = re.compile(r"(?:@[A-Za-z0-9_.-]+/)?[A-Za-z0-9_][A-Za-z0-9_.-]{0,210}")
PYTHON_PIN = re.compile(
    r"\s*([A-Za-z0-9][A-Za-z0-9_.-]{0,210})(?:\s*\[[^\]]+\])?\s*==\s*"
    r"(v?[0-9][A-Za-z0-9.!+_-]{0,79})\s*(?=\s*(?:;|#|--hash(?:=|\s)|$))",
    re.IGNORECASE,
)
SEMVER = re.compile(r"v?\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?(?:\+[A-Za-z0-9.-]+)?")
MAX_PACKAGES = 500
MAX_FINDINGS = 20


def parse_packages(filename: str, source: str) -> tuple[set[Package], bool]:
    """Return pinned package coordinates and whether some entries were unresolved."""
    packages: set[Package] = set()
    skipped = False

    def add(ecosystem, name, version):
        nonlocal skipped
        if not isinstance(name, str) or not isinstance(version, str) or not NAME.fullmatch(name):
            skipped = True
            return
        if ecosystem == "PyPI":
            if "@" in name or not re.fullmatch(
                r"v?[0-9][A-Za-z0-9.!+_-]{0,79}", version, re.IGNORECASE
            ):
                skipped = True
                return
            name = re.sub(r"[-_.]+", "-", name).lower()
        elif len(version) > 80 or not SEMVER.fullmatch(version):
            skipped = True
            return
        packages.add(Package(ecosystem, name, version))

    def python_requirements(requirements):
        nonlocal skipped
        if not isinstance(requirements, (tuple, list)):
            raise TypeError
        for requirement in requirements:
            match = PYTHON_PIN.match(requirement)
            if match:
                add("PyPI", match[1], match[2])
            elif requirement.strip() and not requirement.lstrip().startswith(
                (
                    "#",
                    "--index-url",
                    "--extra-index-url",
                    "--trusted-host",
                )
            ):
                skipped = True

    if REQUIREMENTS.fullmatch(filename):
        python_requirements(re.sub(r"\\\r?\n", " ", source).splitlines())
    elif filename.endswith((".toml", ".lock")) and filename != "Pipfile.lock":
        data = tomllib.loads(source)
        if filename == "pyproject.toml":
            project = data.get("project", {})
            python_requirements(project.get("dependencies", ()))
            for group in project.get("optional-dependencies", {}).values():
                python_requirements(group)
            if "dependencies" in project.get("dynamic", ()) or "poetry" in data.get("tool", {}):
                skipped = True
        else:
            for entry in data["package"]:
                if filename == "Cargo.lock":
                    if not entry.get("source", "").startswith(
                        (
                            "registry+https://github.com/rust-lang/crates.io-index",
                            "sparse+https://index.crates.io/",
                        )
                    ):
                        skipped = True
                        continue
                    add("crates.io", entry.get("name"), entry.get("version"))
                elif (
                    filename == "uv.lock"
                    and "registry" not in entry.get("source", {})
                    or filename == "poetry.lock"
                    and entry.get("source", {}).get("type")
                    in {
                        "git",
                        "url",
                        "file",
                        "directory",
                    }
                ):
                    skipped = True
                else:
                    add("PyPI", entry.get("name"), entry.get("version"))
    else:
        data = json.loads(source)
        if filename == "Pipfile.lock":
            for name, entry in (*data.get("default", {}).items(), *data.get("develop", {}).items()):
                version = entry.get("version", "")
                add("PyPI", name, version[2:] if version.startswith("==") else "")
        elif filename == "package.json":
            for section in (
                "dependencies",
                "devDependencies",
                "optionalDependencies",
                "peerDependencies",
            ):
                for name, version in data.get(section, {}).items():
                    add("npm", name, version)
        elif "packages" in data:
            for path, entry in data["packages"].items():
                if path and "node_modules/" in path and not entry.get("link"):
                    name = entry.get("name") or path.rsplit("node_modules/", 1)[1]
                    add("npm", name, entry.get("version"))
        else:
            pending = list(data["dependencies"].items())
            while pending:
                name, entry = pending.pop()
                add("npm", name, entry.get("version"))
                pending.extend(entry.get("dependencies", {}).items())
    return packages, skipped


class DependencyScanner:
    def __init__(self, read_file: FileReader | None = None, osv: OsvClient | None = None):
        self.read_file = read_file
        self.osv = osv

    def scan(self, diff: str) -> ScanResult:
        packages: set[Package] = set()
        notes = []
        unresolved = skipped = 0
        changed = ((change.path.rsplit("/", 1)[-1], change) for change in file_changes(diff))
        manifests = (
            (name, change)
            for name, change in changed
            if name in SUPPORTED or name in UNSUPPORTED or REQUIREMENTS.fullmatch(name)
        )
        for name, change in islice(manifests, MAX_FILES):
            if name in UNSUPPORTED or (source := change.read(self.read_file)) is None:
                skipped += 1
                continue
            try:
                parsed, partial = parse_packages(name, source)
            except (KeyError, ValueError, TypeError, AttributeError, RecursionError):
                skipped += 1
                continue
            packages.update(parsed)
            unresolved += partial
        if next(manifests, None) is not None:
            notes.append(f"Dependency scan limited to {MAX_FILES} files")
        if skipped:
            notes.append(f"{skipped} dependency file(s) unsupported, unreadable, or invalid")
        if unresolved:
            notes.append(
                f"{unresolved} dependency file(s) contain entries without supported exact versions"
            )
        if not packages:
            return ScanResult("Dependency triage", notes=tuple(notes))
        if len(packages) > MAX_PACKAGES:
            notes.append(f"OSV lookup limited to {MAX_PACKAGES} package versions")
        selected = sorted(packages)[:MAX_PACKAGES]
        if self.osv is None:
            with requests.Session() as session:
                session.trust_env = False
                return self._lookup(OsvClient(session), selected, notes)
        return self._lookup(self.osv, selected, notes)

    @staticmethod
    def _lookup(osv: OsvClient, packages: list[Package], notes: list[str]) -> ScanResult:
        matches, partial = osv.query(packages)
        advisories, partial_aliases = osv.resolve_cves(matches)
        if partial:
            notes.append("OSV lookup incomplete")
        if partial_aliases:
            notes.append("Some OSV advisories could not be checked for CVE aliases")
        if len(advisories) > MAX_FINDINGS:
            notes.append(f"Showing {MAX_FINDINGS} of {len(advisories)} OSV advisories")
        findings = tuple(
            Finding(identifier, len(advisories[identifier]))
            for identifier in sorted(advisories)[:MAX_FINDINGS]
        )
        return ScanResult("Dependency triage", findings, tuple(notes))
