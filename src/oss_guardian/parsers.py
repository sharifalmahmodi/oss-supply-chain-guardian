"""Dependency-manifest parsers.

Supported inputs (auto-detected by file name):

===================  ==========  ============================================
File                 Ecosystem   Notes
===================  ==========  ============================================
requirements*.txt    PyPI        pins, ranges, extras, markers, -r includes
Pipfile.lock         PyPI        resolved versions + hashes
poetry.lock          PyPI        resolved versions (TOML)
package-lock.json    npm         lockfile v1/v2/v3, scoped packages
yarn.lock            npm         v1 and Berry (v2+) blocks
Cargo.lock           crates.io   resolved versions + checksums
go.mod               Go          require blocks, indirect marking
Gemfile.lock         RubyGems    GEM specs section
===================  ==========  ============================================

Parsers never execute manifest content and never follow URLs. Unpinned or
range-only entries are kept in the inventory (version=None) because "we do
not know what will be installed" is itself a supply-chain finding.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from .models import Package

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - 3.10 fallback
    tomllib = None  # type: ignore[assignment]


class ParseError(ValueError):
    """Raised when a manifest cannot be parsed; message names the file."""


# --------------------------------------------------------------------------- #
# PyPI: requirements.txt
# --------------------------------------------------------------------------- #

_REQ_RE = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9])"
    r"\s*(?:\[[^\]]*\])?\s*(?P<spec>[<>=!~].*)?$"
)
_PIN_RE = re.compile(r"==\s*([A-Za-z0-9][A-Za-z0-9.!+_-]*)")


def parse_requirements(text: str, source: str, base_dir: Path | None = None,
                       _depth: int = 0) -> list[Package]:
    packages: list[Package] = []
    for raw in text.splitlines():
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("-r ", "--requirement ")):
            included = line.split(None, 1)[1].strip()
            if base_dir is not None and _depth < 5:
                target = (base_dir / included).resolve()
                # Refuse to wander outside the scanned tree via ../.. chains.
                if target.is_file() and str(target).startswith(str(base_dir.resolve().parent)):
                    packages.extend(parse_requirements(
                        target.read_text(encoding="utf-8", errors="replace"),
                        str(target), target.parent, _depth + 1))
            continue
        if line.startswith("-"):
            # Editable installs, index URLs, hash lines etc. are not packages;
            # they are surfaced by the caller via the unpinned count only if
            # they carry a name, which they do not here.
            continue
        # Strip environment markers and inline hashes.
        line = line.split(";", 1)[0].split("--hash", 1)[0].strip().rstrip("\\").strip()
        if " @ " in line:  # direct URL reference: name @ https://...
            name = line.split(" @ ", 1)[0].strip()
            packages.append(Package("pypi", name, None, source, pinned=False))
            continue
        match = _REQ_RE.match(line)
        if not match:
            continue
        spec = (match.group("spec") or "").strip()
        pin = _PIN_RE.search(spec)
        if pin and "," not in spec:
            packages.append(Package("pypi", match.group("name"), pin.group(1), source))
        else:
            packages.append(Package("pypi", match.group("name"), None, source, pinned=False))
    return packages


def parse_pipfile_lock(text: str, source: str) -> list[Package]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ParseError(f"{source}: invalid JSON ({exc})") from exc
    packages = []
    for section in ("default", "develop"):
        for name, meta in (data.get(section) or {}).items():
            version = str(meta.get("version", "")).lstrip("=") or None
            hashes = meta.get("hashes") or []
            packages.append(Package(
                "pypi", name, version, source,
                direct=section == "default",
                integrity=hashes[0] if hashes else None))
    return packages


def _parse_toml_packages(text: str, source: str) -> list[dict]:
    if tomllib is not None:
        try:
            data = tomllib.loads(text)
        except Exception as exc:  # tomllib.TOMLDecodeError
            raise ParseError(f"{source}: invalid TOML ({exc})") from exc
        return data.get("package") or []

    # Python 3.10 has no tomllib. Poetry and Cargo lockfiles expose the
    # fields this tool needs as simple strings in [[package]] tables, so
    # parse that narrow, well-defined subset without adding a dependency.
    packages: list[dict] = []
    current: dict | None = None
    field_re = re.compile(
        r'^(name|version|checksum)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|\'([^\']*)\')\s*(?:#.*)?$'
    )
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line == "[[package]]":
            current = {}
            packages.append(current)
            continue
        if line.startswith("["):
            current = None
            continue
        if current is None:
            continue
        match = field_re.match(line)
        if match:
            value = match.group(2) if match.group(2) is not None else match.group(3)
            current[match.group(1)] = value
    return packages


def parse_poetry_lock(text: str, source: str) -> list[Package]:
    return [
        Package("pypi", str(p["name"]), str(p.get("version") or "") or None, source)
        for p in _parse_toml_packages(text, source) if p.get("name")
    ]


def parse_cargo_lock(text: str, source: str) -> list[Package]:
    return [
        Package("crates", str(p["name"]), str(p.get("version") or "") or None,
                source, integrity=p.get("checksum"))
        for p in _parse_toml_packages(text, source) if p.get("name")
    ]


# --------------------------------------------------------------------------- #
# npm: package-lock.json / yarn.lock
# --------------------------------------------------------------------------- #

def parse_package_lock(text: str, source: str) -> list[Package]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ParseError(f"{source}: invalid JSON ({exc})") from exc
    packages: list[Package] = []
    root_deps = set()
    pkgs = data.get("packages")
    if isinstance(pkgs, dict):  # lockfile v2/v3
        root = pkgs.get("") or {}
        for field in ("dependencies", "devDependencies", "optionalDependencies"):
            root_deps.update((root.get(field) or {}).keys())
        for path, meta in pkgs.items():
            if not path or not isinstance(meta, dict):
                continue
            name = meta.get("name") or path.rsplit("node_modules/", 1)[-1]
            if not name or meta.get("link"):
                continue
            packages.append(Package(
                "npm", name, meta.get("version"), source,
                direct=name in root_deps,
                license=meta.get("license"),
                integrity=meta.get("integrity")))
    deps = data.get("dependencies")
    if isinstance(deps, dict) and not packages:  # lockfile v1
        def walk(tree: dict, direct: bool) -> None:
            for name, meta in tree.items():
                if not isinstance(meta, dict):
                    continue
                packages.append(Package(
                    "npm", name, meta.get("version"), source,
                    direct=direct, integrity=meta.get("integrity")))
                walk(meta.get("dependencies") or {}, False)
        walk(deps, True)
    return packages


_YARN_V1_RE = re.compile(r'^"?((?:@[^/"]+/)?[^@"]+)@[^"]*"?:\s*$')
_YARN_VERSION_RE = re.compile(r'^\s+version[: ]\s*"?([^"\s]+)"?\s*$')
_YARN_RESOLUTION_RE = re.compile(r'^\s+resolution:\s*"((?:@[^/"]+/)?[^@"]+)@npm:([^"]+)"')


def parse_yarn_lock(text: str, source: str) -> list[Package]:
    packages: list[Package] = []
    current: str | None = None
    for line in text.splitlines():
        header = _YARN_V1_RE.match(line)
        if header and not line.startswith((" ", "\t")):
            current = header.group(1)
            continue
        resolution = _YARN_RESOLUTION_RE.match(line)  # Berry
        if resolution:
            packages.append(Package("npm", resolution.group(1), resolution.group(2), source))
            current = None
            continue
        version = _YARN_VERSION_RE.match(line)
        if version and current:
            packages.append(Package("npm", current, version.group(1), source))
            current = None
    return packages


# --------------------------------------------------------------------------- #
# Go: go.mod ; Ruby: Gemfile.lock
# --------------------------------------------------------------------------- #

_GO_REQUIRE_RE = re.compile(r"^\s*([\w./~-]+)\s+(v[^\s]+)(\s+//\s*indirect)?\s*$")


def parse_go_mod(text: str, source: str) -> list[Package]:
    packages = []
    in_block = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("require ("):
            in_block = True
            continue
        if in_block and stripped == ")":
            in_block = False
            continue
        candidate = stripped[len("require "):] if stripped.startswith("require ") else stripped
        if in_block or stripped.startswith("require "):
            match = _GO_REQUIRE_RE.match(candidate)
            if match:
                packages.append(Package(
                    "go", match.group(1), match.group(2), source,
                    direct=match.group(3) is None))
    return packages


_GEM_SPEC_RE = re.compile(r"^    ([A-Za-z0-9._-]+) \(([^)]+)\)\s*$")


def parse_gemfile_lock(text: str, source: str) -> list[Package]:
    packages = []
    in_gem_specs = False
    for line in text.splitlines():
        if line.strip() == "specs:" and not line.startswith("    "):
            in_gem_specs = True
            continue
        if in_gem_specs and line and not line.startswith(" "):
            in_gem_specs = False
        if in_gem_specs:
            match = _GEM_SPEC_RE.match(line)
            if match:
                version = match.group(2).split("-")[0]  # drop platform suffix
                packages.append(Package("rubygems", match.group(1), version, source))
    return packages


# --------------------------------------------------------------------------- #
# Dispatch / discovery
# --------------------------------------------------------------------------- #

_PARSERS = {
    "pipfile.lock": parse_pipfile_lock,
    "poetry.lock": parse_poetry_lock,
    "package-lock.json": parse_package_lock,
    "yarn.lock": parse_yarn_lock,
    "cargo.lock": parse_cargo_lock,
    "go.mod": parse_go_mod,
    "gemfile.lock": parse_gemfile_lock,
}

MANIFEST_NAMES = set(_PARSERS) | {"requirements.txt"}
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "vendor", "target"}


def is_manifest(path: Path) -> bool:
    name = path.name.lower()
    return name in MANIFEST_NAMES or (
        name.startswith("requirements") and name.endswith(".txt"))


def parse_file(path: Path) -> list[Package]:
    text = path.read_text(encoding="utf-8", errors="replace")
    name = path.name.lower()
    if name.startswith("requirements") and name.endswith(".txt"):
        return parse_requirements(text, str(path), path.parent)
    parser = _PARSERS.get(name)
    if parser is None:
        raise ParseError(f"{path}: unsupported manifest type")
    return parser(text, str(path))


def discover_manifests(root: Path) -> list[Path]:
    if root.is_file():
        return [root]
    found = []
    for path in sorted(root.rglob("*")):
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        if path.is_file() and is_manifest(path):
            found.append(path)
    return found


def collect_packages(paths: list[Path]) -> tuple[list[Package], list[str]]:
    """Parse every manifest, de-duplicate, keep the strongest record.

    A pinned record wins over an unpinned one; a direct record wins over a
    transitive one. Parse failures are returned as warnings, never swallowed.
    """
    merged: dict[tuple, Package] = {}
    warnings: list[str] = []
    for path in paths:
        try:
            parsed = parse_file(path)
        except (ParseError, OSError) as exc:
            warnings.append(str(exc))
            continue
        for pkg in parsed:
            existing = merged.get(pkg.key)
            if existing is None:
                merged[pkg.key] = pkg
            else:
                existing.direct = existing.direct or pkg.direct
                existing.license = existing.license or pkg.license
                existing.integrity = existing.integrity or pkg.integrity
    # Drop an unpinned duplicate when the same package is pinned elsewhere.
    pinned_names = {(p.ecosystem, p.name) for p in merged.values() if p.version}
    packages = [p for p in merged.values()
                if p.version or (p.ecosystem, p.name) not in pinned_names]
    packages.sort(key=lambda p: (p.ecosystem, p.name, p.version or ""))
    return packages, warnings
