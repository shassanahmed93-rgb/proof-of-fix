# Proof of Fix

A continuous-monitoring pipeline that runs every day: it builds the FedRAMP inventory workbook, reads Trivy scans and updates the POA&M. It is built around one rule: **a POA&M item closes only on positive evidence that the weakness is fixed.**

Most pipelines close an item when the finding stops appearing in today's scan. But a finding also disappears when:

- the scan failed,
- CI scanned a newly built image that hasn't been deployed,
- the scanner's vulnerability database is out of date, or
- the advisory was withdrawn while the package stayed the same.

Proof of Fix treats each of these as **unverified**, keeps the item open, and says why. Every day's outputs go into a hash-chained ledger, so nobody can quietly edit last week's evidence.

![Report](docs/report.png)

## The job and the requirement it proves

**Target role:** GRC Engineer / Continuous Monitoring (ConMon) Engineer, FedRAMP.

**Requirement:** *"Build a continuous monitoring evidence pipeline that proves the authorized state every day, in machine-readable form where the framework allows."*

**Done when:**
- One run produces the inventory, the scan results and an updated POA&M.
- A second run closes a fixed finding on its own.

In the demo, day 1 opens 10 findings. On day 2, `openssl` on the web service is upgraded and redeployed, and `V-0006` closes with the evidence attached: the package version before and after, the digest of the deployed image, and the SHA-256 of the scan report.

## What I built

```
AWS inventory (EC2, ECS, RDS, S3, ELB) ─┐
Trivy JSON reports (--list-all-pkgs) ───┼─> trust check per asset ─> POA&M engine ─> workbooks + OSCAL JSON + decision log
Deviation requests (reviews.csv) ───────┘   (ok / failed / wrong       (open, close with proof,    │
                                              artifact / stale DB)       unverified, coverage gaps) └─> hash-chained ledger ─> HTML report
```

**Trust check.** A scan counts as evidence for an asset only if all of these hold:
- it exited successfully,
- it includes the full package list,
- its vulnerability database is less than 48 hours old,
- for containers, it scanned the image digest that production is running.

**Closure rules.** An open finding that is missing from today's scan:

| Situation | Decision |
|---|---|
| Asset terminated or gone from inventory | Close: asset retired |
| No trusted scan of the asset today | **Unverified**, stays open |
| Package no longer installed | Close: package removed |
| Package version unchanged | **Unverified**: finding vanished, nothing changed. Needs review |
| Package version changed | Close: upgraded, with old and new version as evidence |

**Coverage gaps.** An asset in the inventory without a trusted scan gets its own POA&M item, mapped to RA-5 and CM-8. It closes when the asset is scanned or retired.

**Due dates.** Set from the detection date using FedRAMP remediation windows: Critical and High 30 days, Moderate 90, Low 180.

**Deviation requests.** False positive, risk adjustment and operational requirement. A request applies only if it has an approver and is in date. When it expires, the item goes back to its original treatment. The demo includes one request that is never applied (no approver) and one that expires.

**Outputs for each day** (`out/runs/<date>/`):
- `inventory_workbook.xlsx` / `.csv`: columns follow the FedRAMP Integrated Inventory Workbook.
- `poam.xlsx`: Open and Closed tabs, columns follow the FedRAMP POA&M template, with closure evidence.
- `poam.oscal.json`: an OSCAL-shaped POA&M.
- `decisions.json`: every change, with its reason and evidence.
- `scan_coverage.json`: trust status of every asset's scan.

**Ledger.** `out/ledger.jsonl` records the SHA-256 of every input and output file, plus the hash of the previous day's entry. `python -m pof verify` recomputes all of them.

**Code.** Python standard library only, including the xlsx writer. 11 tests.

### The demo story (3 days, fictional)

| Day | What happens | Naive pipeline | Proof of Fix |
|---|---|---|---|
| 12-14 | Baseline scan of 3 EC2 hosts and 3 ECS services | opens 10 | opens 10, applies 2 approved deviations, ignores 1 unapproved |
| 12-15 | web really fixed openssl and redeployed | closes it | **closes it with evidence** |
| | CI scanned new api image `b3`; production still runs `b1` | closes the curl CVE | unverified: wrong image |
| | app-host-02 scan timed out | closes the openssh CVE | unverified, plus a coverage gap item |
| | sudo finding vanished, sudo not upgraded | closes it | unverified: version unchanged |
| | new instance batch-01, never scanned | doesn't notice | coverage gap item |
| 12-16 | api deploys `b3`; host-02 scans with openssh upgraded | – | closes both, with evidence |
| | worker scanned with a 4-day-old vulnerability DB | closes the busybox CVE | unverified: stale DB |
| | false-positive approval expired | – | item reopens |
| | batch-01 terminated | – | coverage gap closes: asset retired |

**Result: 5 wrong closures avoided and 6 closures with proof in three days.**

## How to run it

You need Python 3.10 or newer. No packages are required.

```bash
python -m pof demo                 # runs all three days, builds out/report.html, checks the ledger
python -m pof verify               # re-check every recorded hash
python -m unittest discover -s tests -t .
```

Run a single day from your own files:

```bash
python -m pof run --day path/to/day --as-of 2026-12-20
```

The folder needs `aws_inventory.json`, `scan_index.json` and the reports. `scripts/make_demo.py` shows the format.

### Live mode (optional)

Use only an AWS account and hosts you own.

```bash
pip install boto3
python -m pof collect --region us-east-1 --profile sandbox --out day/   # read-only AWS calls
python -m pof scan --day day/                                            # Trivy on each service's running image digest
python -m pof run --day day/ --as-of 2026-12-20
```

`collect` reads each ECS service's image digest from the running task, not the task definition's tag, so the scan targets what is actually deployed.

**Not yet tested live:** the live paths haven't been run against a real account in this repo. Trivy wasn't installed on the machine I built this on, so the demo replays reports written in Trivy's JSON format (`SchemaVersion 2`, `--list-all-pkgs`). Host scanning is left to an SSM run of Trivy on each host.

## What I would do differently in production

- **Use real version ordering.** Closing on "version changed" accepts a downgrade. Production should compare versions properly for each distro (dpkg, rpm, apk) and require the fixed version or later.
- **Use the official templates and validate the OSCAL.** Fill the actual FedRAMP IIW and POA&M template files, and validate the OSCAL output against the NIST schema. I followed their column names, not the files.
- **Make the ledger independent.** A hash chain stops silent edits, but whoever holds the files can rebuild the whole chain. Production should sign each entry, or write it to WORM storage such as S3 Object Lock, so the evidence doesn't depend on trusting the operator.
- **Add milestones and vendor dependencies.** FedRAMP expects planned milestones, vendor check-ins and BOD 22-01 (KEV) dates. Only the core columns are populated here.
- **Track deviations properly.** Deviation requests belong in a ticketing system with AO approval records, not a CSV.
- **Cover more than containers.** AWS Config, or per-service listing, would catch untagged and non-container resources. Inspector or authenticated host scans would replace the SSM-plus-Trivy assumption for EC2.
- **Separate scan coverage from monthly compliance.** One missed daily scan opens a coverage item here. FedRAMP's actual requirement is monthly scanning of the full inventory, so production should report both.

## What I learned

- **Absence of evidence is not evidence of a fix.** The core of this project is a short list of reasons a finding can disappear. Each needs a different response, and only one of them is a fix.
- **Scan the deployed artifact, not the latest build.** CI pipelines scan what they just built. Auditors care about what is running. Comparing the scanned digest with the deployed digest is a one-line check, but without it, closed items can be wrong.
- **A missed scan is a weakness in itself.** Treating "no trusted scan" as a POA&M item means a broken scanner stays visible, instead of quietly lowering the finding count.
- **Deviations need to expire.** An approval without an expiry date becomes permanent. Expired approvals reopen items automatically, so a false-positive decision gets reviewed again.
- **Make the evidence reproducible.** Fixed timestamps in the xlsx writer and UUIDs derived from content mean the same inputs give byte-identical outputs. That makes the ledger meaningful, and there's a test for it.

## Data and scope

Everything in `data/` is fictional:
- the AWS account is AWS's documentation example (`123456789012`),
- the IPs are from documentation ranges,
- every CVE ID uses the year `0000`, so it can't collide with a real advisory.

Nothing in the demo scans or contacts any system.

## License

MIT
