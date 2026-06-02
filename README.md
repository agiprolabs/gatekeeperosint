# GatekeeperOSINT

**API-First Compliance-Gated OSINT Control Plane & Dynamic Data Fusion Engine**

GatekeeperOSINT is a secure, open-source threat intelligence gateway designed for autonomous AI agents, security teams, and agentic workflows. It aggregates public and regulated intelligence sources under a strict, compliance-audited policy engine.

GatekeeperOSINT enforces permissible-purpose gating at the API and library boundaries *before* external connectors are constructed or queries are fired, making it a reliable reference pattern for building compliant, auditable skips-trace and OSINT automation systems.

---

## 🚀 Key Features

*   **API-First & Model Context Protocol (MCP)**: Implements high-density REST endpoints and a standardized MCP server for native integration with Claude Code, Claude Desktop, and other agentic platforms.
*   **Decoupled PDP-PEP Compliance Gate**: Separates policy decision and enforcement, allowing dynamic verification of user credentials and asserted permissible purposes against regulatory regimes (GLBA, DPPA, FCRA) before fetching data.
*   **Ephemerality & Non-Accretion**: Uses query-scoped, job-isolated caching rather than a subject-indexed database, preventing the compilation of persistent subject profiles.
*   **Dynamic Data Fusion Engine**: Normalizes provider JSON payloads, extracts security pivot indicators, and automatically builds a cryptographically auditable threat graph (adjacency list).
*   **High-Density TUI & REPL**: Features a keyboard-driven Textual dashboard and an interactive natural-language REPL for analysts.
*   **Immutable Cryptographic Audit Chain**: Chain-links all transaction records using a SHA-256 hash sequence and blocks database mutations using SQLite triggers.

---

## 🏛️ Gating & Compliance Architecture (PDP-PEP)

The platform decoupling ensures that no connector is initialized, no cache is checked, and no network traffic is sent until authorization succeeds.

```mermaid
sequenceDiagram
    autonumber
    actor Principal
    participant Gateway as API Gateway (PEP)
    participant PDP as Policy Decision Point
    participant DB as SQLite Cache
    participant Connector as Regulated Provider

    Principal->>Gateway: Query Request (Target, Declared Purpose, API Key)
    alt API Key Invalid or Missing
        Gateway-->>Principal: 401 Unauthorized (Failure Recorded)
    else API Key Valid
        Gateway->>Gateway: Identify Needed Source Connectors
        loop For each planned source
            Gateway->>PDP: authorize(Principal, Purpose, Source, Target)
            alt PDP Authorization Fails
                PDP-->>Gateway: Access Denied (False)
                Gateway-->>Principal: 403 Forbidden (Denial Recorded, Execution Halted)
            else PDP Authorization Success
                PDP-->>Gateway: Authorized (True)
                Gateway->>DB: Check Cache by Job ID (Query-Scoped)
                alt Cache Hit
                    DB-->>Gateway: Return Cached Provider Payload
                else Cache Miss
                    Gateway->>Connector: Instantiate Lazy Property & Query API
                    Connector-->>Gateway: Return Live Payload
                    Gateway->>DB: Save Raw Payload to Cache (Job-Isolated)
                end
            end
        end
        Gateway->>Gateway: Run Fuser & Minimize Returned Fields
        Gateway-->>Principal: Response Payload (Minimized Fields & Query Digest Recorded)
    end
```

---

## 📊 Database Schema (Threat Graph)

GatekeeperOSINT records jobs, caches payloads query-scoped, and indexes resolved indicators in a relational correlation graph:

```text
  [ search_jobs ] 
         │ (1:N)
         ▼
  [ raw_provider_results ] ──(resolves)──► [ entities ]
                                                 │ (1:N)
                                                 ▼
                                           [ entity_links ]
```

*   `search_jobs`: Tracks incoming requests (target, target type, created time, status).
*   `raw_provider_results`: JSON payload caching mapped to unique job IDs to reduce external credits usage.
*   `entities`: Clean registry of normalized indicator assets (IP, domain, email, username, phone, hash, url).
*   `entity_links`: Relational graph edges connecting entities (e.g. associating an email to a username presence or a domain to WHOIS contact details).

---

## 🕵️ Structured Scrapers & Data Discoveries

GatekeeperOSINT replaces fragile browser automation scrapers with clean, async HTTP REST and ArcGIS endpoints to retrieve land management, property tax, and assessor records:

*   **Juneau, AK Assessor**: Queries their direct public ArcGIS REST service to retrieve real estate values, ownership history, and property boundaries.
*   **Loudoun County, VA Assessor**: Crawls Loudoun County public land records endpoints for parcel details and tax records.
*   **Bernalillo County, NM Assessor (Bernco)**: Connects directly to Albuquerque/Bernalillo County ArcServer REST services (Layer 240) to correlate Geographic and property owner records.
*   **Lake County, IL Assessor**: Interfaces with public assessment databases to pull land valuations and property details.
*   **Lake County, OH Assessor**: Queries public property parcel search endpoints.
*   **Miami-Dade County, FL Property Assessor**: Targets the Miami-Dade property search REST API to fetch ownership, parcel tax values, and historic transfers.

---

## ⚙️ Installation & Setup

GatekeeperOSINT is packaged and managed using `uv`.

```bash
# Clone the repository
git clone https://github.com/agiprolabs/gatekeeperosint.git
cd gatekeeperosint

# Sync the virtual environment and install dependencies
uv sync --dev --all-extras
```

### Configuration

Create a `.env` file in the root directory to store your configurations and API keys:

```ini
# Core Paid Control Plane Auth Key
DOSSIER_API_KEY=gatekeeper_dev_key_99

# External Threat Intelligence & Identity Provider Keys
SHERLOCKEYE_API_KEY=your_sherlockeye_key
CENSYS_API_ID=your_censys_id
CENSYS_SECRET=your_censys_secret
VIRUSTOTAL_API_KEY=your_virustotal_key
ABUSEIPDB_API_KEY=your_abuseipdb_key
HIBP_API_KEY=your_hibp_key
GITHUB_TOKEN=your_github_token
```

---

## 💻 How to Run

### 1. API Control Plane Gateway (REST API)
Start the FastAPI REST gateway to serve programmatic requests:
```bash
uv run gatekeeperosint web
```
Exposes endpoints on `http://localhost:8000`:
*   `POST /api/v1/investigate`: Runs target lookup, caches outcomes, and fuses them.
*   `GET /api/v1/jobs`: Retrieves investigation job lists.
*   `GET /api/v1/entities`: Queries resolved entities index.
*   `GET /api/v1/entities/{entity_id}/graph`: Fetches the threat graph (adjacency list).

> All endpoints are protected using the `X-API-Key` header validation matching `DOSSIER_API_KEY`.

### 2. Model Context Protocol (MCP) Server
To attach GatekeeperOSINT's toolset directly to Claude Code or Claude Desktop:
```bash
uv run gatekeeperosint mcp
```
Provides tools: `lookup_identity`, `lookup_infrastructure`, `lookup_exposure`, and `lookup_reputation`.

### 3. Terminal UI (TUI)
Launch the Textual-based terminal dashboard:
```bash
uv run gatekeeperosint tui
```

### 4. Interactive Natural Language REPL
Interact with the agent using natural language:
```bash
uv run gatekeeperosint repl
```

---

## 🧪 Running Tests & Verifying Invariants

Ensure all core engine features, caching blocks, fuser checks, and endpoint routers validate cleanly:
```bash
uv run pytest
```

The test suite runs adversarial tests against our core invariants (INV-1: Gate-Before-Retrieval, INV-2: Non-Accretion, INV-3: Minimum Corroboration, INV-4: Regulated-Dark, INV-6: Hash-Chained Audit Logs) and validates that the tests fail when compliance controls are disabled.
