# PhishCFP

PhishCFP is a phishing website detection framework based on credential-flow provenance. Unlike detection approaches that primarily rely on mutable surface features such as URLs, HTML structures, screenshots, or logos, PhishCFP analyzes where credentials collected by a webpage are transmitted and determines whether the destination is consistent with the identity claimed by the page.

PhishCFP consists of three main modules:

1. **SECD-Based Credential Input Component Detection** uses a self-evolving multimodal web agent (`SECD`) with memory-guided planning, diagnostic backtracking, and gated online evolution to expose hidden login interfaces and locate credential-input components.
2. **High-Entropy Canary-Based Credential Tracking** generates format-valid synthetic credentials, injects them into the detected inputs, and tracks their plaintext or encoded representations in browser-context network traffic.
3. **Dual-Branch Collaborative Consistency Verification** compares credential destinations with the recognized brand domain or the current page domain and produces the final `phish` or `benign` result.

**PhishCFP uses randomly generated Canary values and does not require real user credentials.**

## Repository layout

```text
PhishCFP/
├── code/
│   ├── secd/                           # SECD self-evolving credential input detector
│   │   ├── action_state/               # Browser action execution and state-graph pruning
│   │   ├── agent/                      # Multimodal Planner, Critic, LLM client, and prompts
│   │   ├── configs/default.yaml        # Default SECD configuration
│   │   ├── evolution/                  # Memory bank, reflection engine, and macro skills
│   │   ├── perception/                 # Accessibility Tree (ATree) extraction, grounding, and screenshot annotation
│   │   ├── detector.py                 # SECDDetector coordinator
│   │   ├── result.py                   # DetectionResult container
│   │   ├── runtime.py                  # Observation, guarded dispatch, and geometry helpers
│   │   ├── schemas.py                  # Pydantic data contracts
│   │   ├── storage.py                  # Atomic JSON/JSONL persistence
│   │   └── cli.py                      # Standalone SECD entry point
│   ├── canary_tracking.py              # Canary generation, field extraction, and flow tracking
│   ├── consistency_verification.py     # Dual-branch consistency verification
│   ├── PhishCFP.py                     # End-to-end detector and CLI entry point
│   └── brand_domains_list.json         # Brand and official-domain knowledge base
├── data/                               # Lightweight sample subset (see data/README.md for full datasets)
│   ├── D_bench/
│   │   └── urls.csv                    # Sample subset of D_bench
│   ├── D_per/                          # Sample subset of D_per
│   │   ├── real/
│   │   │   ├── url/
│   │   │   ├── html/
│   │   │   └── visual/
│   │   ├── synthetic/
│   │   │   ├── url/
│   │   │   ├── html/
│   │   │   └── visual/
│   ├── D_SSO/
│   │   └── urls.txt                    # Sample subset of D_SSO
│   ├── README.md
│   └── manifest.json
├── tools/                              # Dataset preprocessing, sanitization, and audit utilities
├── .env.example                        # Environment variable template for LLM API credentials
├── .gitignore
├── LICENSE
├── requirements.txt
└── README.md
```

To keep this repository lightweight, the `data/` directory includes only a small sample subset for code inspection and local testing; download the full archive from https://drive.google.com/drive/folders/1iEtwVutfGdMfYebssp8agWqZ0GifdH26?usp=drive_link. In `D_per`, samples are grouped by source (`real` or `synthetic`) and perturbation dimension (`url`, `html`, or `visual`). Relative artifact paths in each `samples.csv` file are resolved from the directory containing that CSV file.

## Requirements

The recommended environment is:

- Python 3.11 or 3.12;
- Playwright 1.45 or later, earlier than 2.0 (with Chromium);
- OpenAI-compatible multimodal LLM API endpoint supporting image inputs and strict JSON-schema Chat Completions;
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

Copy `.env.example` to `.env` and configure your API key (and optional `OPENAI_BASE_URL` for compatible endpoints):

```bash
cp .env.example .env
```

Network access is required when detecting live websites. Because PhishCFP interacts with untrusted webpages, it should be executed in an isolated virtual machine or container without personal cookies, saved passwords, browser extensions, or access to sensitive internal networks.

## Running PhishCFP

### Detection workflow

For each input URL, PhishCFP performs the following steps:

1. **Initialize the browser context.** PhishCFP creates a fresh isolated Chromium context, starts monitoring context-wide requests and redirects, and installs SECD's perception hooks before navigating to the target URL.
2. **Expose and locate credential inputs.** SECD extracts the page's Accessibility Tree (ATree) and annotated viewport screenshot, retrieves relevant prior UI memories via L2-normalized semantic embeddings and applicable macro actions from the action library, executes atomic actions (`click`, `input`, `enter`, `dismiss`) or single-step macro actions (`macro`) with diagnostic backtracking (`go_back`) when stalled, and identifies visible credential input components.
3. **Generate and inject Canary values.** If credential inputs are detected, PhishCFP maps SECD's localized controls to structured field descriptors, generates high-entropy format-valid synthetic values, and fills the corresponding fields.
4. **Track credential flows.** PhishCFP submits the inputs and searches outbound requests for plaintext and supported encoded representations of the Canary values.
5. **Verify destination consistency & evolve.** The verifier extracts brand evidence from the credential page and compares the credential destination with the official brand domain or the page domain. When online evolution is enabled, SECD prunes the state transition graph to distill the shortest successful path, archives newly discovered page structures encountered through from-scratch exploration into the persistent memory bank (`artifacts/memory`) indexed by the initial observation embedding, and mines frequent action sequences into macro actions in the action library (`artifacts/skills`).
6. **Return the result.** PhishCFP outputs a JSON record containing the SECD trajectory, detected credential fields, online evolution status, LLM usage telemetry, credential-flow evidence, consistency-verification result, final prediction, errors, and execution time.

### Detecting a single URL

Run the following command from the repository root (pass any multimodal model name supported by your OpenAI-compatible endpoint via `--model`; `GPT-6.1-Sol` is the default backbone configured in `code/secd/configs/default.yaml`):

```bash
python code/PhishCFP.py \
  --url https://example.com \
  --out results/single_url.jsonl \
  --model GPT-6.1-Sol \
  --headless
```

### Detecting multiple URLs

Prepare a UTF-8 text file containing one URL per line. Empty lines and lines beginning with `#` are ignored.

```bash
python code/PhishCFP.py \
  --urls input_urls.txt \
  --out results/batch_results.jsonl \
  --model GPT-6.1-Sol \
  --headless \
  --concurrency 2
```

### Command-line options

- `--url`: detects one URL.
- `--urls`: reads target URLs from a UTF-8 text file.
- `--out`: specifies the required JSONL output path.
- `--model`: overrides the multimodal LLM model name defined in `code/secd/configs/default.yaml`.
- `--secd-config`: specifies a custom SECD YAML configuration file.
- `--secd-work-dir`: sets the directory for per-URL SECD observation and trajectory artifacts (default: `artifacts/secd_runs`).
- `--max-steps` / `--action-budget`: overrides SECD's per-URL browser interaction budget (default: from SECD config, `20`).
- `--evolution` / `--no-evolution`: enables or disables SECD online self-evolution (memory retrieval, reflection, and macro skill learning).
- `--concurrency`: sets the maximum number of concurrently processed URLs; the default is `2`.
- `--navigation-timeout`: sets the navigation timeout in seconds; the default is `30`.
- `--page-budget`: sets the end-to-end time budget per URL in seconds; the default is `120`.
- `--limit`: processes only the first specified number of input URLs.
- `--headless` / `--no-headless`: runs Chromium without or with a visible browser window.

The file specified by `--out` uses JSON Lines format and contains one detection result per input URL. PhishCFP also creates `<output-file>.summary.json`, which records the number of processed URLs and the counts of `phish`, `benign`, and `error` results. The output directory is created automatically when it does not already exist.

### Running SECD standalone

To inspect a single webpage with the SECD credential-input detector independently of the full PhishCFP pipeline, run:

```bash
PYTHONPATH=code python -m secd.cli https://example.com \
  --model GPT-6.1-Sol \
  --output artifacts/runs
```

> [!NOTE]
> Live-site results may vary because phishing websites expire and legitimate websites may change their DOM, routing logic, bot defenses, and SSO providers. 
>
> Only analyze websites that you are authorized to access.
