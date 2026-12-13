"""
Validate Sublime rules, insights and signals against the Sublime playground API.

Checks:
  - every *-rules/*.yml (detection-rules, discovery-rules) compiles as a rule
  - every insights/**/*.yml and signals/**/*.yml compiles (wrapped in length([...]) >= 0)
  - no .yaml files anywhere, and no .yml files in the repository root

Usage:
  python scripts/validate_rules.py            # validate against the API
  python scripts/validate_rules.py --dry-run  # only parse files and run local checks
"""
import glob
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

import yaml

VALIDATE_URL = "https://playground.sublimesecurity.com/v1/rules/validate"
TIMEOUT_SECONDS = 30


MAX_REDIRECTS = 3
_redirect_logged = set()


def _post(payload, url=VALIDATE_URL):
    """POST the payload, following 307/308 redirects (which keep the method and body) to https URLs."""
    data = json.dumps(payload).encode("utf-8")
    for _ in range(MAX_REDIRECTS + 1):
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=TIMEOUT_SECONDS) as resp:
                return resp.status, resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as e:
            location = e.headers.get("Location")
            if e.code in (307, 308) and location:
                new_url = urllib.parse.urljoin(url, location)
                if not new_url.startswith("https://"):
                    return e.code, "Refusing non-https redirect to {}".format(new_url)
                if (url, new_url) not in _redirect_logged:
                    print("Note: {} redirects ({}) to {}".format(url, e.code, new_url))
                    _redirect_logged.add((url, new_url))
                url = new_url
                continue
            return e.code, e.read().decode("utf-8", errors="replace")
    return 310, "Too many redirects (last URL: {})".format(url)


def _load(path):
    with open(path, "r", encoding="utf-8") as f:
        parsed = yaml.safe_load(f)
    if not isinstance(parsed, dict) or not parsed.get("source"):
        raise ValueError("{}: missing 'source'".format(path))
    parsed.pop("type", None)
    return parsed


def _wrap_insight_or_signal(parsed):
    parsed["source"] = "length([\n\n" + parsed["source"] + "\n]) >= 0"
    return parsed


def main():
    dry_run = "--dry-run" in sys.argv
    errors = []

    yaml_files = [p for p in glob.glob("**/*.yaml", recursive=True) if not p.startswith(".git/")]
    if yaml_files:
        errors.append("Use the .yml extension, not .yaml: {}".format(", ".join(sorted(yaml_files))))

    root_yml = glob.glob("*.yml")
    if root_yml:
        errors.append("No .yml files allowed in the repository root: {}".format(", ".join(sorted(root_yml))))

    targets = [(p, False) for p in sorted(glob.glob("*-rules/*.yml"))]
    for folder in ("insights", "signals"):
        targets += [(p, True) for p in sorted(glob.glob(os.path.join(folder, "**", "*.yml"), recursive=True))]

    for path, wrap in targets:
        try:
            payload = _load(path)
        except Exception as e:  # noqa: BLE001 - report any parse problem
            errors.append("{}: could not parse YAML: {}".format(path, e))
            continue
        if wrap:
            payload = _wrap_insight_or_signal(payload)

        if dry_run:
            print("OK (parsed)  {}".format(path))
            continue

        status, body = _post(payload)
        if status == 200:
            print("OK           {}".format(path))
        else:
            print("FAIL ({})   {}\n  {}".format(status, path, body.strip()))
            errors.append("{}: validation failed with HTTP {}".format(path, status))

    print()
    if errors:
        print("Validation failed:")
        for e in errors:
            print("  - " + e)
        return 1
    print("All {} files passed.".format(len(targets)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
