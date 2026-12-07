import re
from pathlib import Path


FULL_SHA = re.compile(r"[0-9a-f]{40}\Z")
USES_LINE = re.compile(r"^\s*(?:-\s*)?uses:\s*(\S+?)\s*(?:#.*)?$")


def scan_workflow(path):
    violations = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        match = USES_LINE.match(line)
        if not match:
            continue
        reference = match.group(1)
        if reference.startswith("./"):
            continue
        if "@" not in reference:
            violations.append((path, line_number, reference, "external action has no ref"))
            continue
        action, ref = reference.rsplit("@", 1)
        if not action or not FULL_SHA.fullmatch(ref):
            violations.append((path, line_number, reference, "external action is not pinned to a full commit SHA"))
    return violations


def scan_directory(directory):
    paths = sorted(Path(directory).glob("*.yml")) + sorted(Path(directory).glob("*.yaml"))
    return [violation for path in paths for violation in scan_workflow(path)]


def main():
    violations = scan_directory(".github/workflows")
    for path, line_number, reference, reason in violations:
        print(f"{path}:{line_number}: {reason}: {reference}")
    if violations:
        raise SystemExit(1)
    print("workflow action policy passed: every external action uses a full commit SHA")


if __name__ == "__main__":
    main()
