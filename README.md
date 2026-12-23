# GuardianTrace

A local-first file security and indirect prompt-injection defense system (`MITRE ATLAS: AML.T0051`). It inspects untrusted files before they enter retrieval workflows, blocks poisoned context, correlates threats across files, and records every verdict in a tamper-evident audit chain.

## Core Features
- **Deep File Scan & RAG Safety Gate:** Parses files and excludes detected injection lines before they enter ChromaDB.
- **Hybrid Multi-Agent Review:** Combines deterministic regex/policy rules with vector similarity (ChromaDB) and multi-agent debate (**Organizer**, **Red-Team Critic**, **CISO Judge**) for explainable 0–100 risk scoring.
- **Vault, Auto-Sanitize & Quarantine:** Isolates malicious files and creates `[REDACTED]` copies for sensitive data while preserving originals.
- **Cross-File Threat Correlation:** Uses NetworkX to link files sharing credentials, paths, endpoints, or processes.
- **Tamper-Evident Forensics:** Chains audit events with SHA-256 hashes and generates downloadable incident PDF reports.
- **Graceful Offline Fallback:** Falls back to deterministic rules and local scoring if the Groq API is unavailable or rate-limited.

## Tech Stack
- **Backend & API:** Python, FastAPI, Uvicorn
- **Frontend:** HTML, Tailwind CSS
- **Reasoning & Vector Store:** Groq API, ChromaDB, Embeddings
- **Graph & Integrity:** NetworkX, SHA-256 Hash Chain, PDF Reports

## Benchmarks
- **Tests Passed:** 16 / 16
- **False Positives:** 0
- **Paraphrase Robustness:** 75%

## Quick Start
```powershell
.\venv\Scripts\Activate.ps1
uvicorn api:app --reload
