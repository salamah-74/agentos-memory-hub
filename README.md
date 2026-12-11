# AgentOS Memory Hub — shared, owner-approved memory for Claude Code and Codex

AI coding assistants start every session with no memory of previous ones. Decisions, project context and corrections are lost, or they pile up in ad-hoc notes the assistant can quietly overwrite.

This project gives **Claude Code and OpenAI Codex one shared long-term memory**, stored as plain Markdown in an Obsidian vault. Its central rule: **assistants can read and propose, but only the human owner can commit a write**, and every write is verified against an independent audit log.

- **How it plugs in:**
  - Claude Code and Codex lifecycle hooks capture candidate memories and inject relevant context at session start.
  - A stdio MCP server exposes `memory_context`, `memory_search`, `memory_read`, `memory_propose`, `memory_update`, `memory_pending` and `memory_status`.
- **What's interesting:** the approval model, integrity checks and threat model. Highlights:
  - approvals bound to an exact plan hash;
  - evidence re-hashed before staging;
  - atomic writes with backups;
  - loopback-only telemetry with receipts verified against an independent log;
  - fail-open hooks that never block the assistant.
- **Stack:** Python 3.12+ standard library only (sqlite3, json, http.client, unittest). No third-party dependencies.
- **Tests:** `python scripts/check.py` runs 61 tests (60 pass and 1 is skipped on Windows, where creating symlinks needs elevated rights).

## Architecture

```mermaid
flowchart LR
    CC[Claude Code] -- lifecycle hooks --> Hook[memory_hook.py]
    CX[Codex] -- lifecycle hooks --> Hook
    CC -- stdio MCP --> MCP[memory_mcp.py]
    CX -- stdio MCP --> MCP
    Hook -- "capture candidates<br/>(no raw transcripts)" --> Mem
    Hook -- "retrieve bounded context" --> Mem
    Hook -. spawn .-> Tick[memory_tick.py<br/>consolidate]
    MCP -- "propose / update / pending" --> Mem[Memory<br/>agentos/memory.py]
    MCP -- "search / read" --> Hub
    Mem <--> Q[(SQLite queue<br/>events · candidates · cache)]
    Mem -- "stage plan + before/after hashes" --> Plans[(staged plans)]
    Owner([Owner]) -- "memory_admin apply (approval = plan SHA-256)" --> Mem
    Mem --> Hub[Hub<br/>agentos/core.py]
    Hub -- "atomic write + backup" --> Vault[(Obsidian vault<br/>Markdown)]
    Hub -- "/health /prewrite /pulse" --> Plugin["Obsidian plugin listener<br/>127.0.0.1 only"]
    Plugin --> Log[(plugin access log)]
    Hub -- "verify receipt" --> Log
```

### The write path, step by step

1. **Capture.** Hooks pick out candidate lines such as "Decision:" or "Next step:"; raw prompts and transcripts are never stored, and session IDs are hashed. Assistants can also call `memory_propose` explicitly, attaching evidence (file path + SHA-256 + optional exact quote).
2. **Queue and de-duplicate.** A candidate's ID is the SHA-256 of its normalised content, so repeats are dropped. A new memory about an existing subject is marked `conflict`, and `memory_update` records which fact it supersedes.
3. **Stage.** Consolidation re-checks every evidence hash and quote, then writes a plan: the proposed note, plus the note's current hash and the hash after the change. The vault itself isn't touched.
4. **Approve.** There is **no apply tool in the MCP server**. The owner runs `memory_admin apply --plan H --approval H`, where the approval must equal the plan's own hash. The Hub then:
   - re-checks the note still matches the recorded before-hash;
   - asks the Obsidian listener for a `/prewrite` veto;
   - takes a backup;
   - writes atomically (temp file → fsync → replace).
5. **Verify.** The Hub reports the write to the local listener. An operation only counts as *verified* when a matching entry appears in the plugin's own durable access log. Uncertain writes are journalled and never blindly replayed.

### Safety decisions

| Threat | Mitigation |
|---|---|
| Assistant writes to memory without consent | No apply capability over MCP; approval is an exact plan hash; writes off by default; exact note allowlist |
| Stale or tampered plan | Before-hash check at apply time; any change to the plan changes its hash |
| Fabricated evidence | Evidence must be under approved roots, outside the vault, not a link, with a matching hash and verbatim quote |
| Path tricks | Rejects `..`, alternate data streams, device names, symlinks and hardlinks (covered by tests) |
| Secrets or personal data entering memory | Regex screens for keys, tokens, private keys, emails and card numbers on every proposal; listener key refused if it sits inside the vault, workspace or any git repo |
| SSRF via listener URL | Numeric loopback only; no proxies or redirects |
| Prompt injection from memory | Retrieved text is labelled as untrusted reference data; pending proposals are never injected as facts |
| Hooks breaking the assistant | Fail-open with a visible message; bounded exponential retry; no daemon and no paid background model calls |

## Running it

```bash
cp config.example.json config.local.json      # point "vault" at an Obsidian vault
python scripts/check.py                       # full test suite (uses temporary fixture vaults)
python -m agentos health
python -m agentos context "my project" --budget 6000
python scripts/memory_mcp.py --config config.local.json --actor claude   # MCP server over stdio
```

Example Claude Code registration (in your `~/.claude.json`):

```json
{ "mcpServers": { "hivemynd-memory": {
    "command": "python",
    "args": ["-B", "<REPO>/scripts/memory_mcp.py", "--config", "<REPO>/config.local.json", "--actor", "claude"] } } }
```

The Obsidian side uses the community **Hivemynd** plugin by J Tansill for its local listener and access log. It isn't included here: install it separately. All tests run against an in-process fixture listener, so you don't need Obsidian to run them.

## Status

- **Working and in regular use on my machine:**
  - audited vault reads and search;
  - context retrieval for Claude Code and Codex;
  - hook capture into the queue;
  - owner-approved, receipt-verified note writes through the knowledge-sync workflow.
- **Not yet proven end to end:** the memory-specific path (propose → stage → approve → verified write). Candidates currently queue and retry while the Obsidian listener is offline.
- The FactoryOS-v2 knowledge bridge (`agentos/knowledge.py`) is scoped to one hard-coded project name; it should come from config.
- The operations journal grows quickly when the knowledge watcher polls and needs rotation.

## Lessons learned: the read loop

In late November 2026 the knowledge watcher (`scripts/knowledge_watch.py`) got stuck in a read loop. A sync kept failing a safety check, and the watcher had no backoff: after each failure it went straight back to the top of its loop, which sleeps at most 5 seconds, and tried again. With the extra time each attempt took, that came to a retry about every 7 seconds.

Every retry re-read the same project documentation note. On 25, 26 and 30 November the note was read roughly 11,800 times, about 118 million tokens of reads that nobody needed. Meanwhile no note was actually written, because the sync never got far enough to stage anything for approval, so the vault quietly went stale.

What changed:

- **Backoff after failure.** A failed sync now sets the next run a full `interval_seconds` away, the same as a successful one. A persistent failure over one hour at the default 300-second interval now costs 12 attempts instead of about 500.
- **Sync off by default.** `config.example.json` ships with `knowledge.enabled: false` and `mode: "manual"`. Automatic sync is something to turn on deliberately, not something that runs because it was left on.
- **Fewer, shorter notes.** Agents read one short status note per project, once per task, rather than a long documentation note on every pass.

The broader lesson: any loop that reads on a timer needs the same delay on its failure path as on its success path, and a "failed" state should be visible somewhere a person looks, not only in a status file.

## Structure

```
agentos/   core.py (Hub: safe paths, listener client, receipts, stage/apply), memory.py (queue, retrieval,
           consolidation), knowledge.py + indexer.py + mcp.py (project knowledge sync), locking.py
scripts/   memory_mcp.py, memory_hook.py, memory_tick.py, memory_admin.py, knowledge_mcp.py, check.py, ...
tests/     test_integration.py, test_memory.py, test_knowledge.py, test_workflow.py
```
