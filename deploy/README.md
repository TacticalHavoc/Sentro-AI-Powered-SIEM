# AISIEM Containerized Deployment & Orchestration Guide

This directory details the steps to build, configure, run, and verify the containerized deployment of **AISIEM** (WebSocket Receiver, Streamlit Dashboard, and the FastMCP Server).

---

## 1. Prerequisites
Ensure you have the following installed on your system:
*   [Docker](https://docs.docker.com/get-docker/) (v20.10 or higher)
*   [Docker Compose](https://docs.docker.com/compose/install/) (v2.0 or higher)

---

## 2. Configuration & Secrets Handling

Secrets are loaded dynamically via the root `.env` file (which is git-ignored). Before building, verify that your `.env` contains the following keys:

```env
# Google Gemini API credential
GEMINI_API_KEY="your-gemini-api-key-here"

# Cryptographic secret for signing human approval tokens
AISIEM_SIGNING_SECRET="your-high-entropy-signature-signing-secret"
```

> [!WARNING]
> Never commit the `.env` file containing real API keys or signing secrets. Keep them strictly localized.

---

## 3. Deployment Orchestration

Build and run all services in detached mode using Docker Compose:

```bash
# Build the Docker images
docker-compose build

# Start the services in the background
docker-compose up -d
```

### Shared Volume Architecture
All services write to and read from a shared database and audit log. To achieve this, Docker Compose creates a persistent local volume called `shared-data` which mounts to `/app/data` inside all three containers:
*   `aisiem-receiver` writes raw logs to SQLite database `/app/data/soc_records.db` and appends audit trails to `/app/data/audit/audit_trail.json`.
*   `aisiem-dashboard` reads database alerts and audit chains to display them.
*   `aisiem-mcp` queries the database for active assets and ledger blocks.

---

## 4. Service Ports & Listening Endpoints

Once fully spun up, the containers expose the following host ports:

| Service | Port | Endpoint URL | Protocol | Description |
| :--- | :--- | :--- | :--- | :--- |
| **Ingestion Receiver** | `8765` | `ws://localhost:8765` | WebSocket | Ingests fleet agent logs |
| **Streamlit Dashboard** | `8501` | `http://localhost:8501` | HTTP | Human Analyst Console |
| **FastMCP Server** | `8000` | `http://localhost:8000/sse` | HTTP (SSE) | Response Agent Tools Endpoint |

---

## 5. Health Check Verification

Every service includes custom `HEALTHCHECK` definitions in their Dockerfiles. You can verify their health status by running:

```bash
docker ps --format "table {{.Names}}\t{{.Status}}"
```

### Health Check Protocols:
1.  **Ingestion Receiver (`8765`)**: Uses a Python socket check to confirm the WebSocket TCP listener is active:
    ```bash
    python3 -c "import socket; s = socket.socket(); s.connect(('127.0.0.1', 8765))"
    ```
2.  **Streamlit Dashboard (`8501`)**: Queries Streamlit's internal health endpoint:
    ```bash
    curl -f http://localhost:8501/_stcore/health
    ```
3.  **FastMCP Server (`8000`)**: Queries the custom Starlette health endpoint `/health` exposed on the SSE transport layer:
    ```bash
    curl -f http://localhost:8000/health
    ```
