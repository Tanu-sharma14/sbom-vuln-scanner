```regex
██████╗  ██████╗ ███╗   ███╗██████╗ ███████╗██████╗
██╔══██╗██╔═══██╗████╗ ████║██╔══██╗██╔════╝██╔══██╗
██████╔╝██║   ██║██╔████╔██║██████╔╝█████╗  ██████╔╝
██╔══██╗██║   ██║██║╚██╔╝██║██╔══██╗██╔══╝  ██╔══██╗
██████╔╝╚██████╔╝██║ ╚═╝ ██║██████╔╝███████╗██║  ██║
╚═════╝  ╚═════╝ ╚═╝     ╚═╝╚═════╝ ╚══════╝╚═╝  ╚═╝
```

[![Go](https://img.shields.io/badge/Go-1.25-00ADD8?style=flat&logo=go&logoColor=white)](https://go.dev)
[![License: AGPLv3](https://img.shields.io/badge/License-AGPL_v3-purple.svg)](https://www.gnu.org/licenses/agpl-3.0)

> SBOM generator and vulnerability matcher that scans Go, Node.js, and Python
> projects, produces SPDX 2.3 and CycloneDX 1.5 documents, and cross-references
> every package against the OSV and NVD vulnerability databases.

Point it at a project directory and it answers one question: **which of the
hundreds of libraries this project depends on have known security
vulnerabilities, and which version fixes them?**

---

## Try It (60 seconds)

**Requires:** Go 1.21 or newer ([download](https://go.dev/dl/))

```bash
git clone https://github.com/Tanu-sharma14/sbom-scanner.git
cd sbom-scanner
go build -o bomber-web ./cmd/web
./bomber-web
```

On Windows, run `.\bomber-web.exe` instead of `./bomber-web`.

Open <http://localhost:8090> — you get a terminal in the browser. Type:

```
vuln .        # scans this repo itself
report .      # opens a full HTML report in a new tab
help          # list every command
```

Any path works, not just this repo:

```
vuln /path/to/some/node-or-python-project
```

The first run downloads advisory data from OSV, so give it a minute. Results
are cached in SQLite afterwards.

Prefer the original CLI? `go build -o bomber ./cmd/bomber` then
`./bomber vuln ./my-project`.

---

## Credits & Attribution

This project is based on the open-source SBOM generator from the
[Cybersecurity-Projects](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/intermediate/sbom-generator-vulnerability-matcher)
repository by [CarterPerez-dev](https://github.com/CarterPerez-dev).
Licensed under AGPL 3.0 — see [LICENSE](LICENSE).

All CLI, scanner, parser, SBOM-generation, and vulnerability-matching logic is
the original author's work. My additions are described below.

---

## My Contributions

### Web terminal UI (`cmd/web/`)

A browser-based terminal shell for the scanner, written as a separate `main`
package so the original CLI and internal packages stay untouched. It calls
`internal/scanner`, `internal/parser`, `internal/graph`, and `internal/vuln`
directly rather than duplicating any logic.

| Command | What it does |
|---------|--------------|
| `scan <path>` | Walks the directory and resolves the dependency graph |
| `vuln <path>` | Scans, then matches every package against OSV |
| `report <path>` | Opens a full HTML report in a new tab |
| `clear` / `help` | Screen and usage |

Command history works with the arrow keys, like a real shell.

### HTML report page (`/report`)

A standalone, printable report rendered server-side with `html/template`:

- **Summary cards** — total, direct, and transitive package counts, advisory
  count, and affected-package count
- **Grouped by package**, not a flat list — a library with ten advisories
  reads as one block instead of ten scattered rows
- **Direct dependencies first**, then sorted by advisory count. Direct
  dependencies are the ones you can actually upgrade, so they lead
- **Linked advisory IDs** — GHSA IDs resolve to the GitHub Advisory Database,
  CVE IDs to NVD, anything else to OSV
- **Print stylesheet** so the report saves cleanly as a PDF

### Design notes

The web layer adds no third-party dependencies — it is `net/http` and
`html/template` from the standard library. The scan and OSV lookup run inside a
three-minute request context, and the existing SQLite cache means a repeat scan
of the same project returns almost instantly.

---

## What It Does

- Multi-ecosystem dependency scanning (Go `go.mod`/`go.sum`, Node.js
  `package.json`/`pnpm-lock.yaml`, Python `pyproject.toml`/`uv.lock`)
- Dependency graph construction with cycle detection and depth tracking
- SBOM generation in SPDX 2.3 and CycloneDX 1.5 JSON formats
- Vulnerability matching via OSV batch API (primary) and NVD REST API (optional)
- SQLite-backed response cache with configurable TTL
- Policy engine for CI/CD gates with severity thresholds and depth limits
- Monorepo support with recursive ecosystem detection

---

## CLI Usage

```bash
bomber scan ./my-project                           # scan dependencies
bomber generate ./my-project --format spdx         # SPDX 2.3 SBOM
bomber generate ./my-project --format cyclonedx    # CycloneDX 1.5 SBOM
bomber vuln ./my-project                           # vulnerability scan
bomber check ./my-project --policy policy.yaml     # CI/CD policy gate
```

### Policy file

```yaml
max_severity: medium
max_depth: 5
```

`bomber check` exits with code 1 when violations are found — drop it into any
CI pipeline to fail a build on vulnerable dependencies.

### Optional NVD lookups

OSV is queried by default. To also query NVD, set an API key:

```bash
export BOMBER_NVD_API_KEY=your-key-here
```

---

## Supported Ecosystems

| Ecosystem | Manifest | Lockfile |
|-----------|----------|----------|
| Go | `go.mod` | `go.sum` |
| Node.js | `package.json` | `pnpm-lock.yaml` |
| Python | `pyproject.toml` | `uv.lock` |

---

## Architecture

```
bomber scan ./project/

┌─────────────────────────────────────────────────┐
│                   CLI (cobra)                   │
│  scan • generate • vuln • check                 │
└──────────────────────┬──────────────────────────┘
                       │
         ┌─────────────▼─────────────┐
         │     Scanner Engine        │
         │  walks dir, detects       │
         │  ecosystems, dispatches   │
         └─────────────┬─────────────┘
                       │
        ┌──────────────┼──────────────┐
        ▼              ▼              ▼
   ┌─────────┐   ┌─────────┐   ┌─────────┐
   │Go Parser│   │Node     │   │Python   │
   │go.mod   │   │pnpm-lock│   │uv.lock  │
   │go.sum   │   │pkg.json │   │pyproject│
   └────┬────┘   └────┬────┘   └────┬────┘
        │              │              │
        └──────────────┼──────────────┘
                       ▼
         ┌─────────────────────────┐
         │   Dependency Graph      │
         │  direct + transitive    │
         │  cycle detection        │
         └────────────┬────────────┘
                      │
            ┌─────────┼─────────┐
            ▼                   ▼
   ┌──────────────┐   ┌──────────────┐
   │ SPDX 2.3     │   │ CycloneDX    │
   │ Generator    │   │ 1.5 Generator│
   └──────┬───────┘   └──────┬───────┘
          │                   │
          └─────────┬─────────┘
                    ▼
         ┌─────────────────────┐
         │  Vulnerability      │
         │  Matcher            │
         │  OSV API (primary)  │
         │  NVD API (optional) │
         │  SQLite cache       │
         └─────────┬───────────┘
                   ▼
    ┌──────────────┴──────────────┐
    ▼                             ▼
┌─────────────────┐     ┌─────────────────────┐
│  Policy Engine  │     │  Web UI (added)     │
│  --check mode   │     │  terminal shell     │
│  exit code 0/1  │     │  + HTML report      │
└─────────────────┘     └─────────────────────┘
```

---

## Stack

**Language:** Go 1.25

**Dependencies:** cobra (CLI), fatih/color (terminal), go-toml/v2 (TOML),
yaml.v3 (YAML), modernc.org/sqlite (cache), google/uuid (CycloneDX),
testify (tests)

The web UI adds nothing to this list — it uses only `net/http` and
`html/template` from the standard library.

---

## Learn

The upstream project ships step-by-step learning material covering security
theory, architecture, and implementation.

| Module | Topic |
|--------|-------|
| [00 - Overview](learn/00-OVERVIEW.md) | Prerequisites and quick start |
| [01 - Concepts](learn/01-CONCEPTS.md) | SBOMs, supply chain security, and vulnerability databases |
| [02 - Architecture](learn/02-ARCHITECTURE.md) | System design and data flow |
| [03 - Implementation](learn/03-IMPLEMENTATION.md) | Code walkthrough |
| [04 - Challenges](learn/04-CHALLENGES.md) | Extension ideas and exercises |

---

## License

AGPL 3.0 — same as the upstream project.