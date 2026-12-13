# Contributing rules

## Repository layout

| Folder | Contents |
| --- | --- |
| `detection-rules/` | Detection rules (`type: "rule"`) |
| `discovery-rules/` | Discovery rules |
| `insights/`, `signals/` | Insight and signal snippets (validated wrapped in `length([...]) >= 0`) |
| `yara/` | YARA signatures |
| `scripts/` | Rule ID generation and validation used by CI |

## Adding or changing a rule

1. **Build and test the rule in Sublime first.** Write it in the rule editor (or accept an ADÉ recommendation), then run
   it with **Hunt with this Rule** over at least 14–30 days and review every match for false positives.
2. **Create the YAML file** in `detection-rules/`, named `<category>_<short_description>.yml`
   (for example `impersonation_suomi_fi.yml`, `link_dropbox_phishing.yml`). Use the `.yml` extension, never `.yaml`.
   Follow the structure of the existing rules:

   ```yaml
   name: "Brand impersonation: Example"
   description: |
     What the rule detects and why.
   type: "rule"
   severity: "high"          # low | medium | high | critical
   authors:
     - twitter: "handle"
   references:
     - Internal Research
   tags:
     - "Impersonation"
   source: |
     type.inbound
     and ...
   attack_types:
     - "Credential Phishing"
   tactics_and_techniques:
     - "Impersonation: Brand"
   detection_methods:
     - "Content analysis"
   ```

   Use explicit parentheses whenever `and` and `or` are combined; the validator warns about mixing them at the same level.
3. **Add a rule ID:**

   ```sh
   pip install -r scripts/generate-rule-ids/requirements.txt
   python scripts/generate-rule-ids/main.py
   ```

   This appends a stable `id` to any rule without one. Never change an existing `id`; it tracks the rule across renames.
4. **Optionally validate locally:** `python scripts/validate_rules.py` (or `--dry-run` without network access).
5. **Open a pull request.** The Rule Validation workflow checks IDs and validates every rule with Sublime's
   `bulk_validate` API; errors and warnings appear as annotations on the file and line. Merge when it is green.
6. **Keep Sublime in sync.** If the rule is already live in a Sublime organization, update it there with the same MQL
   (rule page → **Edit MQL**) after the PR is merged.
