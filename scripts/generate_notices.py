# /// script
# requires-python = ">=3.12"
# dependencies = ["licenseclassifier"]
# ///
"""Write THIRD_PARTY_NOTICES from the module graph of ./cmd/fencer.

Each dependency package's license is the first license file found walking up from the package's
directory to its module root, as go-licenses did. google/licenseclassifier (which go-licenses uses)
has no MIT-0 template, so classification uses licenseclassifier, which covers the SPDX list.
"""

import json
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

from licenseclassifier import identify_license

LICENSE_FILE = re.compile(r"^((un)?licen[cs]e|copying)", re.IGNORECASE)
NOTICE_FILE = re.compile(r"^notice", re.IGNORECASE)
DISALLOWED = frozenset({"SSPL-1.0", "BUSL-1.1"})
DISALLOWED_PREFIXES = ("GPL-", "AGPL-", "LGPL-", "CC-BY-NC")

HEADER = """\
Third-Party Notices
===================

The Fencer CLI binary includes the following third-party Go modules.
Copyright and license text for each module follows. This file is generated
at release time from the module graph of ./cmd/fencer.

The Fencer CLI itself is proprietary software of Fencer, Inc. See LICENSE
in this archive and the Fencer Subscription Services Agreement.

------------------------------------------------------------------------

"""


@dataclass
class LicenseRoot:
    import_path: str
    module_path: str
    version: str
    files: list[Path]
    notices: list[Path]
    licenses: list[str] = field(default_factory=list)


def go_packages(target: str) -> list[dict]:
    out = subprocess.run(["go", "list", "-deps", "-json", target], check=True, capture_output=True, text=True).stdout
    decoder = json.JSONDecoder()
    packages, pos = [], 0
    while pos < len(out):
        if out[pos].isspace():
            pos += 1
            continue
        package, pos = decoder.raw_decode(out, pos)
        packages.append(package)
    return packages


def files_matching(directory: Path, pattern: re.Pattern) -> list[Path]:
    return sorted(p for p in directory.iterdir() if p.is_file() and pattern.match(p.name))


def license_root(package: dict) -> LicenseRoot | None:
    module = package["Module"].get("Replace") or package["Module"]
    module_dir = Path(module["Dir"])
    directory = Path(package["Dir"])
    while True:
        if files := files_matching(directory, LICENSE_FILE):
            relative = directory.relative_to(module_dir).as_posix()
            module_path = package["Module"]["Path"]
            return LicenseRoot(
                import_path=module_path if relative == "." else f"{module_path}/{relative}",
                module_path=module_path,
                version=module.get("Version", ""),
                files=files,
                notices=files_matching(directory, NOTICE_FILE),
            )
        if directory == module_dir or directory.parent == directory:
            return None
        directory = directory.parent


def is_disallowed(license_id: str) -> bool:
    return license_id in DISALLOWED or license_id.startswith(DISALLOWED_PREFIXES)


def main(output: Path) -> int:
    roots: dict[str, LicenseRoot] = {}
    unlicensed: set[str] = set()
    for package in go_packages("./cmd/fencer"):
        if package.get("Standard") or package["Module"].get("Main"):
            continue
        root = license_root(package)
        if root is None:
            unlicensed.add(package["ImportPath"])
        else:
            roots.setdefault(root.import_path, root)

    for root in roots.values():
        found = (match.id for path in root.files for match in identify_license(path.read_text(errors="replace")))
        root.licenses = list(dict.fromkeys(found))

    unknown = sorted(unlicensed | {path for path, root in roots.items() if not root.licenses})
    disallowed = sorted(
        f"{path}: {license_id}"
        for path, root in roots.items()
        for license_id in root.licenses
        if is_disallowed(license_id)
    )
    if unknown:
        print("error: unknown license(s); classify them before shipping:", *unknown, sep="\n  ", file=sys.stderr)
    if disallowed:
        print("error: disallowed license(s) for binary redistribution:", *disallowed, sep="\n  ", file=sys.stderr)
    if not roots:
        print("error: no third-party packages found in ./cmd/fencer", file=sys.stderr)
    if unknown or disallowed or not roots:
        return 1

    ordered = [roots[path] for path in sorted(roots)]
    parts = [HEADER]
    for root in ordered:
        parts.append(
            f"Package: {root.import_path}\n"
            f"License: {', '.join(root.licenses)}\n"
            f"Source:  https://pkg.go.dev/{root.module_path}@{root.version}?tab=licenses\n\n"
        )
    parts.append("------------------------------------------------------------------------\nLicense texts\n")
    parts.append("------------------------------------------------------------------------\n\n")
    for root in ordered:
        for path in root.files + root.notices:
            parts.append(f"===== {root.import_path}/{path.name} =====\n\n{path.read_text(errors='replace')}\n\n")
    output.write_text("".join(parts))
    print(f"wrote {output} ({len(ordered)} packages)")
    return 0


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1])))
