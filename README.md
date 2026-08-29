# PhishCFP

PhishCFP is a phishing website detection framework based on credential-flow provenance. Unlike detection approaches that primarily rely on mutable surface features such as URLs, HTML structures, screenshots, or logos, PhishCFP analyzes where credentials collected by a webpage are transmitted and determines whether the destination is consistent with the identity claimed by the page.

PhishCFP consists of three main modules:

1. **BAPE-Based Credential Input Component Detection** actively interacts with a webpage to expose hidden login interfaces and credential-input components.
2. **High-Entropy Canary-Based Credential Tracking** generates format-valid synthetic credentials, injects them into the detected inputs, and tracks their plaintext or encoded representations in browser-context network traffic.
3. **Dual-Branch Collaborative Consistency Verification** compares credential destinations with the recognized brand domain or the current page domain and produces the final `phish` or `benign` result.

PhishCFP uses randomly generated Canary values and does not require real user credentials.

## Repository layout

```text
PhishCFP/
├── code/
│   ├── bape.py                         # BAPE credential-input detection
│   ├── canary_tracking.py              # Canary generation and credential-flow tracking
│   ├── consistency_verification.py     # Dual-branch consistency verification
│   ├── PhishCFP.py                     # End-to-end detector and CLI entry point
│   └── brand_domains_list.json         # Brand and official-domain knowledge base
├── data/
│   ├── D_bench/
│   │   └── urls.csv                    # 6,838 phishing and 6,838 benign URLs
│   ├── D_per/                          # 1,763 real-world samples and 7,500 synthetic samples
│   │   ├── real/
│   │   │   ├── url/
│   │   │   ├── html/
│   │   │   └── visual/
│   │   ├── synthetic/
│   │   │   ├── url/
│   │   │   ├── html/
│   │   │   └── visual/
│   ├── D_SSO/
│   │   └── urls.txt                    # 200 benign SSO URLs
│   ├── README.md
│   └── manifest.json
├── tools/                              # Dataset organization and sanitization utilities
├── requirements.txt
└── README.md
```

The released datasets contain:

- `D_bench`: 6,838 phishing and 6,838 benign websites, for a total of 13,676 samples.
- `D_per`: 1,763 real and 7,500 synthetic perturbed phishing samples, for a total of 9,263 samples.
- `D_SSO`: 200 benign SSO websites.

In `D_per`, samples are grouped by source (`real` or `synthetic`) and perturbation dimension (`url`, `html`, or `visual`). Relative artifact paths in each `samples.csv` file are resolved from the directory containing that CSV file.

## Requirements

The recommended environment is:

- Python 3.11 or 3.12;
- Playwright 1.45 or later, but earlier than 2.0;
- tldextract 5.x;
- Playwright Chromium;
- Linux for large-scale experiments, or Windows/macOS for local execution.

Create a virtual environment and install the required packages:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m playwright install chromium
```

On Windows PowerShell:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m playwright install chromium
```

Network access is required when detecting live websites. Because PhishCFP interacts with untrusted webpages, it should be executed in an isolated virtual machine or container without personal cookies, saved passwords, browser extensions, or access to sensitive internal networks.

## Running PhishCFP

### Detection workflow

For each input URL, PhishCFP performs the following steps:

1. **Initialize the browser context.** PhishCFP creates a fresh isolated Chromium context and starts monitoring context-wide requests and redirects before navigating to the target URL.
2. **Expose credential inputs.** BAPE constructs semantic observations of the page and iteratively selects and executes interaction actions to reveal credential-input components. The default maximum interaction budget is `T_max = 7`.
3. **Generate and inject Canary values.** If credential inputs are detected, PhishCFP generates high-entropy, format-valid synthetic values and fills the corresponding fields.
4. **Track credential flows.** PhishCFP submits the inputs and searches outbound requests for plaintext and supported encoded representations of the Canary values.
5. **Verify destination consistency.** The verifier extracts brand evidence from the page and compares the credential destination with the official brand domain or the page domain.
6. **Return the result.** PhishCFP outputs a JSON record containing the BAPE trajectory, detected credential fields, credential-flow evidence, consistency-verification result, final prediction, errors, and execution time.

### Detecting a single URL

Run the following command from the repository root:

```bash
python code/PhishCFP.py \
  --url https://example.com \
  --out results/single_url.jsonl \
  --headless \
  --action-budget 7
```

### Detecting multiple URLs

Prepare a UTF-8 text file containing one URL per line. Empty lines and lines beginning with `#` are ignored.

```bash
python code/PhishCFP.py \
  --urls input_urls.txt \
  --out results/batch_results.jsonl \
  --headless \
  --concurrency 2 \
  --action-budget 7
```

### Command-line options

- `--url`: detects one URL.
- `--urls`: reads target URLs from a UTF-8 text file.
- `--out`: specifies the required JSONL output path.
- `--concurrency`: sets the maximum number of concurrently processed URLs; the default is `2`.
- `--action-budget`: sets the BAPE interaction budget; the paper default is `7`.
- `--navigation-timeout`: sets the navigation timeout in seconds; the default is `22`.
- `--page-budget`: sets the end-to-end time budget per URL in seconds; the default is `80`.
- `--limit`: processes only the first specified number of input URLs.
- `--headless` / `--no-headless`: runs Chromium without or with a visible browser window.

The file specified by `--out` uses JSON Lines format and contains one detection result per input URL. PhishCFP also creates `<output-file>.summary.json`, which records the number of processed URLs and the counts of `phish`, `benign`, and `error` results. The output directory is created automatically when it does not already exist.

Live-site results may vary because phishing websites expire and legitimate websites may change their DOM, routing logic, bot defenses, and SSO providers. Only analyze websites that you are authorized to access.
