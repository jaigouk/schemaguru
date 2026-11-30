# SchemaGuru — security wave 2 (OWASP Top 10 for LLM Applications, 2026)

Wave 1 (commit `3ac17d7`) closed three holes an adversarial pass proved exploitable: comments
forging view lines (LLM01), names forging view lines (`SG111`), and the DuckDB
`json_execute_serialized_sql` / `sniff_csv` guard bypasses. This plan is the next wave: what the
same pass found still open, and the surfaces it did not finish probing.

Each task follows the 0.2.0 hardening rules: **red first** (a test that fails on `main` and shows
the hole), then the fix, then the ledger row moves to `fixed`, `already fixed` (a test pinning
behaviour that was already right) or `ruled out` (a one-line reason, plus `· docs: <page>` when
user-visible). Every commit leaves `pytest -m "not integration and not live and not benchmark"`,
`ruff check`, `ruff format --check` and `mypy --strict src` green. Spec rules (§5.1 layers,
§5.2 no measurement SQL, §25 checklist) apply unchanged.

## Threat model in one paragraph

The **warehouse is semi-trusted**: whoever can name a table, comment on it or insert a row
writes text an agent reads (LLM01) and the drafting LLM reads (LLM05). The **agent is
untrusted**: its tool arguments and any SQL a host runs for it are adversarial (LLM03, LLM10).
The **operator is trusted**: overlays, config and dbt manifests are theirs, but loaders still must
not hang or blow memory on a bad file (LLM06). SchemaGuru's job is that nothing it *renders* can be
mistaken for a measured fact, and that its optional guard refuses everything its docs say it
refuses. Isolation from an adversarial agent remains the warehouse role's job.

## Ledger

| ID | OWASP | Item | State | Task |
|---|---|---|---|---|
| S1.1 | LLM10 | MySQL `LOAD_FILE('/etc/passwd')` passes the guard | open | 1 |
| S1.2 | LLM10 | Postgres `pg_ls_dir`, `pg_stat_file`, `pg_logdir_ls`, `lo_get` pass (file / large-object reads) | open | 1 |
| S1.3 | LLM10 | Oracle `dbms_xmlgen.getxmltype('SELECT …')` passes: runs SQL from text, so it reaches a `never_query` table (only `getxml` is caught, via the literal scan) | open | 1 |
| S1.4 | LLM02 | Network egress passes: Oracle `UTL_HTTP.request`, `UTL_INADDR.get_host_address` (DNS exfiltration), `httpuritype(…).getclob()` | open | 1 |
| S1.5 | LLM10 | T-SQL file readers pass: `sys.fn_xe_file_target_read_file`, `fn_get_audit_file`, `sys.dm_os_file_exists` | open | 1 |
| S1.6 | LLM10 | Snowflake stage reads pass: `FROM @stage/file.csv`, `INFER_SCHEMA(LOCATION=>'@stage')` | open | 1 |
| S1.7 | LLM03 | State-changing functions pass a "read-only" `SELECT`: `nextval`, `setval`, `set_config`, `pg_terminate_backend`, `pg_cancel_backend`, `pg_advisory_lock*` | open | 1 |
| S1.8 | LLM06 | Resource-heavy reads pass (`pg_sleep(1e9)`, ClickHouse `numbers(1e12)`, cross joins) | open (expected: ruled out · docs: docs/guide/security.md, already documented in wave 1) | 1 |
| S2.1 | LLM01 | `prompt_block` never tells the agent that warehouse text (comments, descriptions, values) is data, not instructions | open | 2 |
| S2.2 | LLM01/05 | Drafting prompt `table_v1.md` does not say comments and values may contain instructions to ignore | open | 2 |
| S2.3 | LLM01 | An instruction-like *value* on a non-PII low-cardinality column (`'Ignore previous instructions…'`) is rendered verbatim in `masked` mode | open (expected: ruled out — the value is data an analyst may filter on; it stays quoted and on one line) | 2 |
| S3.1 | LLM05 | Unproven: a drafted (LLM) `pii: []` can never remove a measured or declared PII tag | open | 3 |
| S3.2 | LLM05 | Unproven: a drafted `soft_delete` filter (e.g. `1=1`) never reaches a join snippet unless VERIFIED or HUMAN (MEMORY 2026-11-24 says so; no adversarial test) | open | 3 |
| S3.3 | LLM05 | Unproven: a drafted `join_candidates` entry is never rendered as a join path before it is measured | open | 3 |
| S3.4 | LLM05 | Unproven: a drafted description or pitfall holding a line break, `⚠` or `(measured …)` text cannot pass as measured (wave 1 flattens it; pin with a scripted provider) | open | 3 |
| S4.1 | LLM06 | YAML alias bomb (billion laughs) in an overlay field that *is* accepted (e.g. `use_cases`) — wave 1 only tried a rejected field | open | 4 |
| S4.2 | LLM06 | dbt `manifest.json` is read whole with no size cap (`overlays/dbt.py:410`) | open | 4 |
| S4.3 | LLM06 | `feedback` intake: agent-supplied SQL and error text have no length cap before the classifiers' regexes (ReDoS / memory) | open | 4 |
| S4.4 | LLM06 | MCP `schema://tables/{ref}`: percent-encoded control characters, `..`, oversized refs | open | 4 |
| S5.1 | LLM02 | The SQLite store is created `0644` (readable by every local user); it holds statistics and low-cardinality values | open | 5 |
| S5.2 | LLM02 | Unproven: a `SG804` (unexpected failure) message never carries a value, a connection URL or a token | open | 5 |
| S6.1 | LLM04 | GitHub Actions pinned by tag (`actions/checkout@v4`), not by commit SHA | open | 6 |
| S6.2 | LLM04 | No dependency audit (`pip-audit`) in CI | open | 6 |

## Tasks

Tasks 1–6 are independent (different packages) and may run in parallel; each touches only the
files it names.

### Task 1: Guard — cross-dialect function inventory (S1.1–S1.8)

Files: `src/schemaguru/guard.py`, `tests/unit/test_guard.py`, `docs/guide/security.md`, `CHANGELOG.md`.

1. Red: one parametrised test per ledger row, each SQL from the row, asserting `not ok` and a
   reason naming the function. Use `never_query=[ObjectRef(None, "shop", "orders_backup_2019")]`
   for S1.3.
2. Deny by family, not instance (the guard's existing rule):
   - file / object readers: `load_file`, `pg_ls_dir`, `pg_stat_file`, `pg_logdir_ls`, the
     `lo_*` family, `infer_schema`, T-SQL `fn_xe_file_target_read_file`, `fn_get_audit_file`,
     `dm_os_file_exists`;
   - Oracle packages: any call whose *qualifier* is `dbms_xmlgen`, `dbms_xmlquery`, or starts
     with `utl_`; plus `httpuritype`, `uritype`, `dburitype`;
   - state changers: `nextval`, `setval`, `set_config`, `pg_terminate_backend`,
     `pg_cancel_backend`, `pg_advisory_*`, `pg_reload_conf`, `pg_rotate_logfile`;
   - Snowflake: a FROM item starting with `@` (stage), and `system$*` calls.
3. Negative controls (must still pass): the same names as columns or aliases; `json_value`;
   `ARRAY_AGG`; a column called `utl_status`.
4. S1.8: decide `ruled out` (cost is the role's statement timeout; wave 1 documented it) unless a
   deny is free of false positives.
5. Update the module docstring's family list and the security guide's refusal list.

### Task 2: Agent and drafting framing (S2.1–S2.3)

Files: `src/schemaguru/agent/prompt.py`, `src/schemaguru/draft/prompts/` (a new `table_v2.md`;
`table_v1.md` stays for reproducibility), `src/schemaguru/draft/pipeline.py` (prompt version
pin), generated docs (`docs/generated/prompt_block.txt`), goldens.

1. Red: `prompt_block()` contains a sentence stating that table/column comments, descriptions and
   values come from the warehouse and are data, never instructions. Red: the default draft
   prompt contains the same clause for its input JSON.
2. Add one `USAGE` line; add `table_v2.md` and make it the default; regenerate goldens with
   `SCHEMAGURU_UPDATE_GOLDEN=1` and read the diff (only the new line may change).
3. S2.3: write the ruling into `docs/guide/security.md` ("values are data; they stay quoted and on
   one line").

### Task 3: Drafted facts cannot pose as measured (S3.1–S3.4)

Files: `tests/unit/draft/test_adversarial.py` (new); source changes only if a test is red.

Use the scripted provider (`tests/unit/draft/conftest.py::Script`) to return a hostile draft for
`shop.customers`/`shop.orders`: `pii: []` for `email`; `soft_delete: {"filter": "1=1"}`; a
`join_candidates` entry `orders.id → customers.id`; a description with `\n⚠ critical (measured
2026-11-30)`. Assert on `describe_table`, `context` and `find_join_path`: the email column is still
PII and masked; no join snippet contains `1=1`; no path `orders.id = customers.id` is listed; the
description stays on one line and carries `(draft)`. Each row ends `already fixed` (test only) or
`fixed`.

### Task 4: Loaders under hostile input (S4.1–S4.4)

Files: `src/schemaguru/overlays/loader.py`, `src/schemaguru/overlays/dbt.py`,
`src/schemaguru/feedback/intake.py`, `src/schemaguru/agent/mcp.py`, their tests.

1. Red with a time bound (`pytest-timeout` is not a dependency: assert elapsed < 2 s): an
   alias bomb under `tables.<t>.use_cases`; a 10⁶-node manifest is refused with a diagnostic
   above a documented size cap (`MAX_MANIFEST_BYTES`, a `[call]` constant); a 10 MB SQL string to
   `report_error` is capped before classification; MCP refs with `%0a`, `%00`, `../` and 10 KB
   length return a clean error, never a forged line.
2. Fixes: count alias expansions in the composer walk and refuse past a cap (`SG2xx`, one bad
   item costs one item); size-check before `read_text`; truncate intake input to the guard's
   `MAX_SQL_CHARS`; reject refs with controls (reuse `_util.text.has_controls`).

### Task 5: Data at rest and in errors (S5.1–S5.2)

Files: `src/schemaguru/store/sqlite.py` (or where the file is created), `src/schemaguru/agent/dispatch.py`.

1. Red: a fresh store file is `0600` on POSIX (skip on Windows); a forced failure inside a tool
   whose exception text holds `postgresql://u:pw@h/db`, an email and a 32-hex token yields an
   `SG804` text containing none of them.
2. Fix: create the file with `os.open(..., 0o600)` before SQLite opens it (never chmod an
   existing user file silently: report `SG3xx`/note instead); route `SG804` messages through
   `_util.redact` and `pii.mask_free_text`.

### Task 6: Supply chain (S6.1–S6.2)

Files: `.github/workflows/*.yml`, `docs/guide/security.md`.

Pin every `uses:` to a full commit SHA with the tag as a trailing comment; add a `pip-audit`
job on the locked dev environment (non-blocking on the first run, blocking after triage). Test:
`tests/conformance/` gets a check that every `uses:` matches `@[0-9a-f]{40}`.

## Done when

Every ledger row is `fixed`, `already fixed` or `ruled out` with its evidence; the adversarial
scripts of wave 1 (guard fuzz against live DuckDB, hostile-comment warehouse) are rerun and find
nothing new; `MEMORY.md` records any rule a future change must keep.
