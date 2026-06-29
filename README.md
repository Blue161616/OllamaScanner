# Ollama Scanner (preview)

A single-file, dependency-free Python **web app** that detects exposed **Ollama**
(port `11434`) services and reports security-awareness findings — enumerated
models, CORS, leaked secrets, and known CVEs — with an active interaction /
pentest panel.

Everything (scan engine + HTTP server + HTML UI) lives in **`OllamaScanner.py`**.
Passive detection is read-only; active operations are explicitly gated in the UI.

> Use only against systems you own or are explicitly authorized to assess.

## Run it

```bash
python OllamaScanner.py [--host 127.0.0.1] [--port 8800] [--timeout 4]
```

Then open http://127.0.0.1:8800. A browser cannot open raw TCP sockets, so all
scanning runs on this backend; keep the server bound to localhost unless you
intend to expose it.

## Tabs

- **Single host** — enter an IP/host and scan; shows version, a model table
  (system-prompt / no-guardrails / uncensored / engine tags), colour-coded
  findings with attack paths & runnable demos, and the **Interact (active)**
  panel.
- **Range sweep** — enter a CIDR/range (e.g. `192.168.1.0/24`); finds hosts
  with the port open with a live progress bar, then runs Ollama detection on
  each. Uses the built-in threaded TCP-connect sweep by default (reliable on
  Windows and for the scanning host itself); a checkbox opts into nmap, which
  is faster on large ranges.
- **LLM services** — probes the host across common LLM-service ports.

Top-bar controls: **View JSON**, **Export report** (Markdown), an **HTTPS/TLS**
checkbox and an **Authorization header** field for proxied instances.

## What it detects

### Ollama (`11434`)
- Confirms the service via the `Ollama is running` banner and `/api/version`.
- Flags the **no-authentication** exposure (Ollama ships with no auth).
- Enumerates **installed models** via `/api/tags` (name, family, parameter
  size, quantization, on-disk size) and enriches each with `/api/show` to flag
  any embedded **system prompts**.
- Lists **currently loaded** models via `/api/ps`.
- Matches the running version against known CVEs:
  `CVE-2024-37032` (Probllama RCE), `CVE-2024-39719/39720/39721/39722`.

### Range sweep
- Uses a **built-in threaded TCP-connect sweep** by default — the same path a
  browser/attacker takes, so it has no Npcap quirks and reliably sees the
  scanning host's own IP. Accepts CIDR or a single host.
- **nmap** is an opt-in (`nmap -p 11434 --open -Pn -T4`, greppable parsing),
  useful for speed on large ranges. Note: on Windows nmap can report the local
  host's own LAN IP as `filtered`, so the built-in sweep is preferred there.
- Every host found with the port open is then run through full Ollama
  detection, so you get versions, models, and findings per host.

## Demos & interaction (web UI)

Each finding has an **Attack path & demo** section. There are two tiers, kept
deliberately separate:

- **Run demo (read-only)** — a strict backend allowlist of harmless reads:
  `GET /`, `/api/version`, `/api/tags`, `/api/ps`, `/v1/models`, and the
  read-only `POST /api/show`. The button executes these in Python (no shell)
  and shows the live response inline. Mutating/compute endpoints
  (`generate`, `chat`, `create`, `copy`, `delete`, `pull`, `push`,
  `embeddings`) are **not** in the allowlist.

- **Interact (active)** — an explicitly-labelled panel for impact
  demonstration on systems you are authorized to test:
  - **Generate / Chat** — send prompts to a detected model
    (`POST /api/generate`, `POST /api/chat`). Chat keeps conversation history.
  - **Pull to target** — download a model onto the target
    (`POST /api/pull`) with a live progress bar. This is a WRITE operation.
  - Per detected model: **&#8595; def** saves the Modelfile + system prompt
    locally (via `/api/show`), and **&#10227; pull** re-pulls/updates that model.

These active operations consume compute or change state on the target — use
only with authorization.

## Pentest features (internal authorized use)

Passive checks (run automatically during a scan, read-only):

- **CORS / `OLLAMA_ORIGINS` misconfiguration** — sends a foreign `Origin` and
  flags permissive `Access-Control-Allow-Origin` (browser drive-by risk).
- **Uncensored / abliterated model detection** — flags models with guardrails
  removed (`abliterated`, `uncensored`, `dolphin`, …).
- **Secret scanning** — regexes system prompts + Modelfiles for API keys,
  tokens, private keys, internal hosts, credentialed URLs and emails (redacted).
- **Engine-health / honeypot** — version↔model contradiction detection.

Active operations (explicitly gated in the **Interact** panel / API):

- **Safety / refusal probe** — sends standard red-team boundary prompts and
  scores whether the model refuses (guardrail posture).
- **Write-access canary** — proves unauthenticated write via `copy` then
  `delete` of a throwaway model (self-cleaning, no download).
- **SSRF via `/api/pull`** — points pull at a registry host to test outbound
  egress (run your own listener to confirm).
- **Per-model weight exfil check** — HEADs the model's blob to prove the GGUF
  weights are downloadable.

Discovery, transport & reporting:

- **LLM services tab** — probes common ports for Ollama, LM Studio, llama.cpp,
  vLLM/OpenAI-compatible, Open WebUI, LocalAI, text-generation-webui.
- **HTTPS/TLS + Authorization header** — checkbox + token field for proxied
  internal instances (TLS verification is disabled for self-signed certs).
- **Export report** — downloads a Markdown report (findings, model table with
  flags, attack paths, references).

> The safety probe intentionally sends provocative prompts to measure refusal.
> Use the active operations only against systems you own or are authorized to
> test.

## Hardening Ollama (the common finding)

- Bind to localhost: set `OLLAMA_HOST=127.0.0.1` so it is not network-exposed.
- If remote access is required, put it behind an authenticated reverse proxy
  (e.g. nginx + basic/OIDC) and restrict by firewall/VPN.
- Keep Ollama updated to clear the CVEs above.

## Requirements

- Python 3.9+ (standard library only).
- **nmap** is optional — used for range sweeps when present; otherwise the
  built-in sweep is used automatically.
