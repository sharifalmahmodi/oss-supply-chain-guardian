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


def _vcs_or_path_package(target: str, source: str,
                         editable: bool = False) -> Package:
    """Editable / VCS requirement: keep it, with its origin, never drop it."""
    target = target.split(";", 1)[0].strip()
    egg = re.search(r"[#&]egg=([A-Za-z0-9._-]+)", target)
    if re.match(r"^(git|hg|svn|bzr)\+", target) or "://" in target:
        name = egg.group(1) if egg else target.split("#")[0].rstrip("/").rsplit("/", 1)[-1]
        name = re.sub(r"\.git$", "", name) or "unknown"
        return Package("pypi", name, None, source, pinned=False,
                       origin="editable" if editable else "git",
                       origin_ref=target)
    name = egg.group(1) if egg else Path(target).name or "unknown"
    return Package("pypi", name, None, source, pinned=False,
                   origin="editable" if editable else "path",
                   origin_ref=target)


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
        if line.startswith(("-e ", "--editable ", "-e\t", "--editable\t")):
            target = line.split(None, 1)[1].strip()
            packages.append(_vcs_or_path_package(target, source, editable=True))
            continue
        if line.startswith("-"):
            # Index URLs, hash lines etc. are options, not packages.
            continue
        if re.match(r"^(git|hg|svn|bzr)\+", line):
            packages.append(_vcs_or_path_package(line, source))
            continue
        # Strip environment markers and inline hashes.
        line = line.split(";", 1)[0].split("--hash", 1)[0].strip().rstrip("\\").strip()
        if " @ " in line:  # direct URL reference: name @ https://...
            name, _, url = line.partition(" @ ")
            packages.append(Package("pypi", name.strip(), None, source,
                                    pinned=False, origin="url",
                                    origin_ref=url.strip()))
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
            origin, origin_ref = "registry", None
            for kind in ("git", "path", "file"):
                if meta.get(kind):
                    origin, origin_ref = kind, str(meta[kind])
                    if meta.get("ref"):
                        origin_ref += f"@{meta['ref']}"
                    break
            packages.append(Package(
                "pypi", name, version, source,
                direct=section == "default",
                integrity=hashes[0] if hashes else None,
                origin=origin, origin_ref=origin_ref))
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
        r'^(name|version|checksum|source)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|\'([^\']*)\'|\{([^}]*)\})\s*(?:#.*)?$'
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
            if match.group(4) is not None:  # inline table (poetry source)
                value = {}
                for kv in re.finditer(r'(\w+)\s*=\s*"([^"]*)"', match.group(4)):
                    value[kv.group(1)] = kv.group(2)
            else:
                value = match.group(2) if match.group(2) is not None else match.group(3)
            current[match.group(1)] = value
    return packages


def parse_poetry_lock(text: str, source: str) -> list[Package]:
    packages = []
    for p in _parse_toml_packages(text, source):
        if not p.get("name"):
            continue
        src = p.get("source") if isinstance(p.get("source"), dict) else {}
        kind = str(src.get("type") or "")
        if kind in ("git", "directory", "url", "file"):
            origin = kind
            ref = src.get("url") or src.get("reference")
            if src.get("resolved_reference"):
                ref = f"{ref}@{src['resolved_reference']}" if ref else src["resolved_reference"]
        else:  # no source, or legacy custom index: still a registry release
            origin, ref = "registry", src.get("url") if kind == "legacy" else None
        packages.append(Package(
            "pypi", str(p["name"]), str(p.get("version") or "") or None, source,
            origin=origin, origin_ref=ref))
    return packages


def parse_cargo_lock(text: str, source: str) -> list[Package]:
    packages = []
    for p in _parse_toml_packages(text, source):
        if not p.get("name"):
            continue
        src = str(p.get("source") or "")
        if not src:
            # No source: workspace/path member, not a crates.io release.
            origin, ref = "workspace", None
        elif src.startswith("git+"):
            origin, ref = "git", src
        else:  # registry+ / sparse+ crates.io index
            origin, ref = "registry", None
        packages.append(Package(
            "crates", str(p["name"]), str(p.get("version") or "") or None,
            source, integrity=p.get("checksum"), origin=origin, origin_ref=ref))
    return packages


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
        workspace_names = {
            str(meta.get("name")) for path, meta in pkgs.items()
            if path and "node_modules/" not in path and isinstance(meta, dict)
            and meta.get("name")}
        for path, meta in pkgs.items():
            if not path or not isinstance(meta, dict):
                continue
            name = meta.get("name") or path.rsplit("node_modules/", 1)[-1]
            if not name:
                continue
            resolved = str(meta.get("resolved") or "")
            if meta.get("link"):
                if name in workspace_names:
                    continue  # same artifact as its workspace entry below
                origin, ref = "link", resolved or None
            elif "node_modules/" not in path:
                origin, ref = "workspace", path
            elif resolved and not resolved.startswith(("http://", "https://")):
                origin, ref = "link", resolved
            elif resolved.startswith(("https://github.com/", "git+")) or "codeload.github.com" in resolved:
                origin, ref = "git", resolved
            else:
                origin, ref = "registry", None
            packages.append(Package(
                "npm", name, meta.get("version"), source,
                direct=name in root_deps,
                license=meta.get("license"),
                integrity=meta.get("integrity"),
                origin=origin, origin_ref=ref))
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


_YARN_HEADER_RE = re.compile(r'^"?((?:@[^/"]+/)?[^@"]+)@')
_YARN_VERSION_RE = re.compile(r'^\s+version[: ]\s*"?([^"\s]+)"?\s*$')
_YARN_RESOLUTION_RE = re.compile(
    r'^\s+resolution:\s*"((?:@[^/"]+/)?[^@"]+)@([a-z]+):([^"]*)"')
_YARN_RESOLVED_RE = re.compile(r'^\s+resolved\s+"([^"]+)"')


def parse_yarn_lock(text: str, source: str) -> list[Package]:
    """Block parser: origin comes from Berry resolution / v1 resolved URL."""
    packages: list[Package] = []
    current: dict | None = None

    def flush() -> None:
        if not current or not current.get("name"):
            return
        protocol = current.get("protocol")
        if protocol in (None, "npm"):
            origin, ref = "registry", None
            resolved = current.get("resolved") or ""
            if resolved.startswith(("git+", "https://github.com/")) or \
                    "codeload.github.com" in resolved:
                origin, ref = "git", resolved
            elif resolved.startswith(("file:", "link:", "portal:")):
                origin, ref = "link", resolved
        elif protocol in ("workspace", "portal", "link", "patch", "file"):
            origin, ref = protocol, current.get("ref")
        elif protocol in ("git", "github"):
            origin, ref = "git", current.get("ref")
        else:
            origin, ref = "url", current.get("ref")
        packages.append(Package(
            "npm", current["name"], current.get("version"), source,
            origin=origin, origin_ref=ref))

    for line in text.splitlines():
        if line and not line.startswith((" ", "\t", "#")):
            flush()
            header = _YARN_HEADER_RE.match(line)
            current = {"name": header.group(1)} if header else None
            continue
        if current is None:
            continue
        version = _YARN_VERSION_RE.match(line)
        if version:
            current["version"] = version.group(1)
            continue
        resolution = _YARN_RESOLUTION_RE.match(line)
        if resolution:
            current["name"] = resolution.group(1)
            current["protocol"] = resolution.group(2)
            current["ref"] = resolution.group(3)
            continue
        resolved = _YARN_RESOLVED_RE.match(line)
        if resolved:
            current["resolved"] = resolved.group(1)
    flush()
    return packages


# --------------------------------------------------------------------------- #
# Go: go.mod ; Ruby: Gemfile.lock
# --------------------------------------------------------------------------- #

_GO_REQUIRE_RE = re.compile(r"^\s*([\w./~-]+)\s+(v[^\s]+)(\s+//\s*indirect)?\s*$")


def parse_go_mod(text: str, source: str) -> list[Package]:
    packages: list[Package] = []
    replacements: dict[str, str] = {}
    block: str | None = None
    for line in text.splitlines():
        stripped = line.strip()
        for directive in ("require", "replace"):
            if stripped.startswith(f"{directive} ("):
                block = directive
                break
        else:
            if block and stripped == ")":
                block = None
                continue
            directive = block
            candidate = stripped
            for name in ("require", "replace"):
                if stripped.startswith(f"{name} "):
                    directive, candidate = name, stripped[len(name) + 1:]
                    break
            if directive == "require":
                match = _GO_REQUIRE_RE.match(candidate)
                if match:
                    packages.append(Package(
                        "go", match.group(1), match.group(2), source,
                        direct=match.group(3) is None))
            elif directive == "replace" and "=>" in candidate:
                old, _, new = candidate.partition("=>")
                old_module = old.strip().split()[0] if old.strip() else ""
                if old_module:
                    replacements[old_module] = new.strip()
    for pkg in packages:
        target = replacements.get(pkg.name)
        if target:
            # The required version is not what builds: a local path or a
            # fork replaces it, so registry advisories do not describe it.
            pkg.origin = "replaced"
            pkg.origin_ref = target
            if target.startswith((".", "/")):
                pkg.version = None
                pkg.pinned = False
    return packages


_GEM_SPEC_RE = re.compile(r"^    ([A-Za-z0-9._-]+) \(([^)]+)\)\s*$")


def parse_gemfile_lock(text: str, source: str) -> list[Package]:
    packages = []
    section = None
    remote = None
    revision = None
    in_specs = False
    for line in text.splitlines():
        if line and not line.startswith(" "):
            section = line.strip()
            remote = revision = None
            in_specs = False
            continue
        stripped = line.strip()
        if stripped.startswith("remote:"):
            remote = stripped[len("remote:"):].strip()
        elif stripped.startswith("revision:"):
            revision = stripped[len("revision:"):].strip()
        elif stripped == "specs:" and not line.startswith("    "):
            in_specs = True
            continue
        if in_specs:
            match = _GEM_SPEC_RE.match(line)
            if match:
                version = match.group(2).split("-")[0]  # drop platform suffix
                if section == "GIT":
                    origin = "git"
                    ref = f"{remote}@{revision}" if remote and revision else remote
                elif section == "PATH":
                    origin, ref = "path", remote
                else:  # GEM / PLUGIN SOURCE: registry release
                    origin, ref = "registry", None
                packages.append(Package(
                    "rubygems", match.group(1), version, source,
                    origin=origin, origin_ref=ref))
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
                existing.origin_ref = existing.origin_ref or pkg.origin_ref
    # Drop an unpinned registry duplicate when the same package is pinned
    # elsewhere; a non-registry artifact is never a duplicate of a release.
    pinned_names = {(p.ecosystem, p.name) for p in merged.values()
                    if p.version and p.is_registry}
    packages = [p for p in merged.values()
                if p.version or not p.is_registry
                or (p.ecosystem, p.name) not in pinned_names]
    packages.sort(key=lambda p: (p.ecosystem, p.name, p.version or ""))
    return packages, warnings
