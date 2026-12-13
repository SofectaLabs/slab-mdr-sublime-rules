"""
Validate Sublime rules, insights and signals with Sublime's public bulk validation API
(the same endpoint the upstream sublime-security/sublime-rules repository uses).

Checks:
  - every *-rules/*.yml (detection-rules, discovery-rules) compiles as a rule
  - every insights/**/*.yml and signals/**/*.yml compiles (wrapped in length([...]) >= 0)
  - no .yaml files anywhere, and no .yml files in the repository root

Errors and warnings are printed as GitHub Actions annotations on the offending file/line.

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

VALIDATE_URL = "https://play.sublime.security/v1/rules/bulk_validate"
TIMEOUT_SECONDS = 60
BATCH_SIZE = 100
MAX_REDIRECTS = 3
# Fires on most header lookups and is not actionable (same filter as upstream).
NOISE_PREFIX = "This field may be null for MDM retrieval or backtests/hunts"


def _post(body, url=VALIDATE_URL):
    """POST JSON, following 307/308 redirects (which keep the method and body) to https URLs."""
    data = json.dumps(body).encode("utf-8")
    for _ in range(MAX_REDIRECTS + 1):
        req = urllib.request.Request(
            url, data=data, headers={"Content-Type": "application/json"}, method="POST"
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
                print("Note: {} redirects ({}) to {}".format(url, e.code, new_url))
                url = new_url
                continue
            return e.code, e.read().decode("utf-8", errors="replace")
    return 0, "Too many redirects (last URL: {})".format(url)


def _escape_data(s):
    return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_prop(s):
    return _escape_data(s).replace(":", "%3A").replace(",", "%2C")


def _annotate(level, path, message, line=None, col=None):
    loc = "file={}".format(_escape_prop(path))
    if line:
        loc += ",line={}".format(line)
    if col:
        loc += ",col={}".format(col)
    print("::{} {}::{}".format(level, loc, _escape_data(message)))


def _source_offset(path):
    """1-based file line of the first line of the 'source: |' block (for annotations)."""
    with open(path, "r", encoding="utf-8") as f:
        for i, line in enumerate(f, start=1):
            if line.startswith("source:"):
                return i + 1
    return 1


def _build(path):
    with open(path, "r", encoding="utf-8") as f:
        parsed = yaml.safe_load(f)
    if not isinstance(parsed, dict) or not parsed.get("source"):
        raise ValueError("missing 'source'")
    parsed.pop("type", None)
    parsed["source"] = parsed["source"].rstrip("\n")
    wrapped = path.startswith(("insights" + os.sep, "signals" + os.sep))
    if wrapped:
        parsed["source"] = "length([\n" + parsed["source"] + "\n]) >= 0"
    return parsed, wrapped


def _report_diagnostics(response_text, files, wrapped_flags):
    """Annotate each diagnostic; return True if any has severity 'error'."""
    failed = False
    responses = json.loads(response_text).get("validation_responses", [])
    for path, wrapped, resp in zip(files, wrapped_flags, responses):
        for diag in (resp or {}).get("diagnostics") or []:
            message = diag.get("message", "")
            if message.startswith(NOISE_PREFIX):
                continue
            severity = diag.get("severity", "notice")
            start = (diag.get("range") or {}).get("start") or {}
            src_line = start.get("line", 0) - (1 if wrapped else 0)
            line = _source_offset(path) + max(src_line, 0)
            col = start.get("column", 0) + 1
            level = {"error": "error", "warning": "warning"}.get(severity, "notice")
            _annotate(level, path, message, line, col)
            if severity == "error":
                failed = True
    return failed


def _validate_batch(files):
    """Validate a batch; on a whole-batch 400, retry files one by one to name the bad one."""
    payloads, wrapped_flags = [], []
    for path in files:
        payload, wrapped = _build(path)
        payloads.append(payload)
        wrapped_flags.append(wrapped)

    status, body = _post({"rules_or_queries": payloads})
    if status == 200:
        failed = _report_diagnostics(body, files, wrapped_flags)
        for path in files:
            print("checked      {}".format(path))
        return failed
    if status != 400 or len(files) == 1:
        message = body.strip()
        try:
            message = json.loads(body).get("error", {}).get("message", message)
        except (ValueError, AttributeError):
            pass
        for path in files:
            _annotate("error", path, "Validation API returned HTTP {}: {}".format(status, message))
        return True

    print("Batch failed as a whole (HTTP 400); retrying files individually...")
    failed = False
    for path in files:
        failed = _validate_batch([path]) or failed
    return failed


def main():
    dry_run = "--dry-run" in sys.argv
    failed = False

    yaml_files = [p for p in glob.glob("**/*.yaml", recursive=True) if not p.startswith(".git/")]
    for p in sorted(yaml_files):
        _annotate("error", p, "Use the .yml extension, not .yaml")
        failed = True
    for p in sorted(glob.glob("*.yml")):
        _annotate("error", p, "No .yml files allowed in the repository root")
        failed = True

    files = sorted(glob.glob("*-rules/*.yml"))
    for folder in ("insights", "signals"):
        files += sorted(glob.glob(os.path.join(folder, "**", "*.yml"), recursive=True))

    valid_files = []
    for path in files:
        try:
            _build(path)
            valid_files.append(path)
        except Exception as e:  # noqa: BLE001 - report any parse problem
            _annotate("error", path, "Could not parse YAML: {}".format(e))
            failed = True

    if dry_run:
        for path in valid_files:
            print("parsed       {}".format(path))
    else:
        for i in range(0, len(valid_files), BATCH_SIZE):
            failed = _validate_batch(valid_files[i:i + BATCH_SIZE]) or failed

    print()
    if failed:
        print("Validation failed, see the annotations above.")
        return 1
    print("All {} files passed.".format(len(files)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
