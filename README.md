# PhishCFP

PhishCFP is a phishing-website detector based on credential-flow provenance. It actively exposes credential fields with BAPE, injects type-valid Canary values, observes where those values are transmitted, and checks whether the destination is consistent with the page's claimed brand or page domain.

This release contains the PhishCFP implementation and the three datasets described in the paper. 

## Repository layout

```text
PhishCFP/
├── src/
│   ├── cfp_crawl.py              # BAPE + Canary injection + request observation
│   ├── registry.py               # brand/domain and delegated-IdP registry
│   ├── registry2.py              # final consistency decision layer
│   ├── classify_records.py       # JSONL inference entry point
│   ├── brand_domains_140.json
│   └── brand_alias_140.json
├── data/
│   ├── benchmark/
│   ├── perturbation/
│   └── sso/
├── tools/
│   ├── sanitize_release_data.py
│   ├── sanitize_html_artifacts.py
│   └── validate_release.py
└── requirements.txt
```

## Requirements

- Python 3.12 is recommended.
- Chromium installed through Playwright.
- Linux is recommended for large-scale crawling (Ubuntu 22.04 and later).

Create an environment and install dependencies:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m playwright install chromium
```

PowerShell activation on Windows:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m playwright install chromium
```

## Run PhishCFP on URLs

Place one URL per line in `urls.txt`, then run:

```bash
python src/cfp_crawl.py \
  --urls urls.txt \
  --out outputs/crawl.jsonl \
  --headless \
  --mode bape \
  --action-budget 7 \
  --max-rounds 6
```

The crawler creates a fresh Playwright BrowserContext for each URL, detects visible credential fields in every frame, fills type-valid Canary values, advances forms under a bounded rule policy, and searches captured request URLs, bodies, and headers for encoded Canary variants.

Apply the dual-branch PhishCFP decision layer:

```bash
python src/classify_records.py \
  --input outputs/crawl.jsonl \
  --output outputs/predictions.jsonl \
  --brand-vs-page
```

Each prediction is one of `phish` or `benign`.

## Reproduce inference from the released records

The sanitized Benchmark records can be classified without revisiting live websites:

```bash
python src/classify_records.py \
  --input data/benchmark/phish_records.jsonl \
  --output outputs/benchmark_phish_predictions.jsonl \
  --brand-vs-page

python src/classify_records.py \
  --input data/benchmark/benign_records.jsonl \
  --output outputs/benchmark_benign_predictions.jsonl \
  --brand-vs-page
```

For the SSO snapshot:

```bash
python src/classify_records.py \
  --input data/sso/records.jsonl \
  --output outputs/sso_predictions.jsonl \
  --brand-vs-page
```

Live-site results may differ because phishing URLs expire and legitimate login services change routing, DOM structure, bot defenses, and SSO providers over time.

## Dataset versions

The datasets include:

- Benchmark Dataset: 6,838 phishing + 6,838 benign websites.
- Perturbation Dataset: 9,775 samples across URL, visual, and HTML perturbations.
- SSO Dataset: 200 benign SSO websites.

The surviving local files are a later working snapshot and have different counts. This package retains the complete available snapshot and records the discrepancy in `data/manifest.json` and the dataset-specific README files. It does not manufacture a paper-sized subset whose identity cannot be verified.

Validate the release structure and JSONL files with:

```bash
python tools/validate_release.py
```

`CHECKSUMS.sha256` contains SHA-256 hashes for every released file except the checksum file itself. Verify it after transfer with `sha256sum -c CHECKSUMS.sha256` on Linux, or an equivalent SHA-256 utility.

## BAPE modes

- `bape`: deterministic rule-based bounded interaction; this is the default release mode.
- `bape-llm`: optional candidate-button ranking through an OpenAI-compatible endpoint. It is not required for the released core results. Configure it with `CFP_LLM_BASE`, `CFP_LLM_KEY`, and `CFP_LLM_MODEL` if needed.
- `fixed`: fixed-interaction baseline retained only as a compatibility mode inside the crawler.

## Security and ethics

Only analyze URLs that you are authorized to access. Run the crawler as an unprivileged user inside an isolated disposable VM or container. Do not use a browser profile containing personal cookies, credentials, payment data, wallet extensions, or saved passwords. Never replace Canary values with real credentials.

Dataset HTML files and URLs are untrusted. Some sites may still be active, and static HTML may contain scripts or credential-collection endpoints. Do not double-click or browse these artifacts in a normal desktop browser. Network egress controls and a disposable research environment are strongly recommended.

## Publishing large data

The perturbation screenshots and HTML artifacts are too large for ordinary Git objects. The included `.gitattributes` marks them for Git LFS. Alternatively, publish `data/` as a versioned release archive or through an institutional data repository and keep the same directory layout.

## License

No license has been selected in this local package. Add an explicit software and dataset license before public distribution; without a license, third parties do not automatically receive reuse rights.
