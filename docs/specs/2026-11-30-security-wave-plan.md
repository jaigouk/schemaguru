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

Evidence uses the 0.2.0 ledger grammar (`tests/conformance/test_hardening_ledger.py`): `open` →
`Task N`; `fixed` → `test <path>::<name>` (the red-first test); `already fixed` →
`commit <sha> · test <path>::<name>` (the commit that adds the pinning test); `ruled out` → a
one-line reason, plus `· docs: <page>` when user-visible (the page has `## Known limits`).

| ID | OWASP | Item | State | Evidence |
|---|---|---|---|---|
| S1.1 | LLM10 | MySQL `LOAD_FILE('/etc/passwd')` passes the guard | fixed | test tests/unit/test_guard.py::test_s1_file_readers_refused |
| S1.2 | LLM10 | Postgres `pg_ls_dir`, `pg_stat_file`, `pg_logdir_ls`, `lo_get` pass (file / large-object reads) | fixed | test tests/unit/test_guard.py::test_s1_file_readers_refused |
| S1.3 | LLM10 | Oracle `dbms_xmlgen.*` runs SQL from text: `getxml` and `getxmltype` both pass whenever the literal does not itself name a `never_query` table (e.g. built with `chr()`/`replace()`, or any table when no `never_query` is set) | fixed | test tests/unit/test_guard.py::test_s1_3_getxml_refused_without_never_query |
| S1.4 | LLM02 | Network egress passes: Oracle `UTL_HTTP.request`, `UTL_INADDR.get_host_address` (DNS exfiltration), `httpuritype(…).getclob()` | fixed | test tests/unit/test_guard.py::test_s1_oracle_packages_refused |
| S1.5 | LLM10 | T-SQL file readers pass: `sys.fn_xe_file_target_read_file`, `fn_get_audit_file`, `sys.dm_os_file_exists` | fixed | test tests/unit/test_guard.py::test_s1_tsql_file_readers_refused |
| S1.6 | LLM10 | Snowflake stage reads pass: `FROM @stage/file.csv`, `INFER_SCHEMA(LOCATION=>'@stage')`, `system$*` | fixed | test tests/unit/test_guard.py::test_s1_snowflake_stages_refused |
| S1.7 | LLM03 | State-changing functions pass a "read-only" `SELECT`: `nextval`, `setval`, `set_config`, `pg_terminate_backend`, `pg_cancel_backend`, `pg_advisory_lock*` | fixed | test tests/unit/test_guard.py::test_s1_7_state_changers_refused |
| S1.8 | LLM06 | Resource-heavy reads pass (`pg_sleep(1e9)`, ClickHouse `numbers(1e12)`, cross joins) | ruled out | cost is bounded by the warehouse role's statement timeout, not by names the guard can deny · docs: docs/guide/security.md |
| S1.9 | LLM10 | T-SQL bracket-quoted calls (`[sys].[fn_get_audit_file](…)`) bypass every function family: the guard judges only the token directly before `(` | fixed | test tests/unit/test_guard.py::test_s1_9_bracket_calls_refused |
| S1.10 | LLM10 | Inventory extension, same families: Snowflake `directory`, `get_presigned_url`, `build_*_file_url`, `get_stage_location`, `get_absolute_path`, `get_relative_path`; Oracle `bfilename`, qualifiers `dbms_sql`, `dbms_ldap`; T-SQL `fn_trace_gettable`; Postgres `pg_switch_wal`, `pg_create_restore_point`, `pg_stat_reset*`, `pg_notify`, replication-slot functions | fixed | test tests/unit/test_guard.py::test_s1_10_inventory_extension_refused |
| S1.11 | LLM10 | Oracle remote-call syntax `pkg.fn@dblink(` is not seen as a call, so `dbms_xmlgen.getxml@lnk(…)` and `utl_http.request@lnk(…)` pass | fixed | test tests/unit/test_guard.py::test_s1_11_link_call_forms_refused |
| S1.12 | LLM10 | Non-ASCII letters split a name in the tokenizer (`LOAD_FİLE`, `LOAD_FÍLE`), so a denied name spelled with a confusable letter is not matched | fixed | test tests/unit/test_guard.py::test_s1_12_invisible_and_dotless_names_refused |
| S2.1 | LLM01 | `prompt_block` never tells the agent that warehouse text (comments, descriptions, values) is data, not instructions | fixed | test tests/unit/agent/test_prompt.py::test_prompt_block_says_warehouse_text_is_data |
| S2.2 | LLM01/05 | Drafting prompt `table_v1.md` does not say comments and values may contain instructions to ignore | fixed | test tests/unit/draft/test_prompt_version.py::test_default_prompt_is_v2_and_says_input_is_data |
| S2.3 | LLM01 | An instruction-like *value* on a non-PII low-cardinality column (`'Ignore previous instructions…'`) is rendered verbatim in `masked` mode | ruled out | the value is data an analyst may filter on; it stays one quoted item on its line (S2.4) and the prompt says warehouse text is data (S2.1) · docs: docs/guide/security.md |
| S2.4 | LLM01 | A warehouse *value* holding a line break forges a top-level `⚠` line in `masked` mode: `render/table_block.py` `quote()` doubles quotes but never escapes control characters (names use `escape_controls`, comments `one_line`) | fixed | test tests/unit/draft/test_adversarial.py::test_s2_4_value_with_a_line_break_forges_no_line |
| S3.1 | LLM05 | Unproven: a draft that omits a column from `pii` never removes a measured or declared PII tag (holds by construction: the reply schema has no "not PII" value and `pipeline.py` only adds facts; pin it) | already fixed | commit 6a1d61f · test tests/unit/draft/test_adversarial.py::test_s3_1_draft_omitting_pii_keeps_measured_tag |
| S3.2 | LLM05 | Unproven: a drafted `soft_delete` predicate `1=1` never reaches a join snippet unless VERIFIED or HUMAN | already fixed | commit 6a1d61f · test tests/unit/draft/test_adversarial.py::test_s3_2_drafted_soft_delete_never_in_snippet |
| S3.3 | LLM05 | Unproven: an unverified drafted `join_candidates` entry is never rendered as a join path | fixed | test tests/unit/draft/test_adversarial.py::test_s3_3_drafted_join_not_a_path |
| S3.4 | LLM05 | Unproven: a drafted description or pitfall holding a line break, `⚠` or `(measured …)` text cannot pass as measured | already fixed | commit 6a1d61f · test tests/unit/draft/test_adversarial.py::test_s3_4_drafted_text_one_line_and_tagged |
| S3.5 | LLM01/05 | A glossary definition (drafted or not) keeps its line breaks in `explain_term` and `context`, so it forges a top-level `⚠ (measured …)` line: `render/view.py` `ViewBuilder._free` and `agent/dispatch.py` `_free` mask but never `one_line` | fixed | test tests/unit/draft/test_adversarial.py::test_s3_5_drafted_glossary_one_line |
| S3.6 | LLM02 | The free-text card detector (`pii/sweep.py`) matches digit groups greedily and never trims to a Luhn-valid window, so a card next to another number (`qty 12 4111 1111 1111 1111`, or across a line break once text is one-lined) is left unmasked | fixed | test tests/unit/pii/test_sweep.py::test_s3_6_phone_list_shows_no_digit_fragment |
| S3.7 | LLM01 | Non-human free text (warehouse comments, DECLARED/dbt and drafted descriptions) can carry the view's reserved hazard marker `⚠`, so a comment reads like SchemaGuru's own hazard line | fixed | test tests/unit/draft/test_adversarial.py::test_s3_7_warehouse_comment_marker_neutralised |
| S3.8 | LLM02 | The context view masks glossary and metric text under the global value mode (`render/view.py` ~325), while `explain_term` uses the strictest mode of the `maps_to` tables: a per-table `masked`/`none` override is ignored in the view | fixed | test tests/unit/draft/test_adversarial.py::test_s3_8_view_masks_glossary_with_table_override |
| S3.9 | LLM02 | A value cell split by control characters (`4111\t1111\t1111\t1111`, an IBAN or email with a tab or NUL) is not masked on a non-PII column in `masked` mode: `_Analyser.shown()` sweeps the raw value, free text is one-lined first | fixed | test tests/unit/draft/test_adversarial.py::test_s3_9_value_split_by_controls_masked |
| S3.10 | LLM02 | Phone masking is not idempotent: a second sweep masks more (`1+2032996 <phone>+2032996`), so masking is not a fixed point | fixed | test tests/unit/pii/test_sweep.py::test_s3_10_sweep_is_a_fixed_point |
| S3.11 | LLM02 | Detector recall limits: national phone lists, E.164 tails past 15 digits, phones and cards glued to a leading digit or word, a parenthesised card group | ruled out | detector recall limits; masking trades precision for recall and is a safety net, not a guarantee · docs: docs/guide/pii.md |
| S4.1 | LLM06 | YAML alias amplification in an accepted overlay field (`use_cases`, `tables.*.columns: *big` reused across many tables) | fixed | test tests/unit/overlays/test_loader.py::test_alias_bomb_in_use_cases_is_refused_fast |
| S4.2 | LLM06 | dbt `manifest.json` is read whole with no size cap (`overlays/dbt.py:410`) | fixed | test tests/unit/overlays/test_dbt.py::test_manifest_over_the_cap_is_refused_unread |
| S4.3 | LLM06 | `feedback` intake: SQL and error text length before the classifiers' regexes | already fixed | commit 39da24d · test tests/unit/feedback/test_intake.py::test_ten_megabyte_inputs_are_cut_before_classifying |
| S4.4 | LLM06 | MCP `schema://tables/{ref}`: percent-encoded control characters, `..`, oversized refs | fixed | test tests/unit/agent/test_mcp_refs.py::test_refused_refs_echo_no_forged_line |
| S4.5 | LLM06 | A non-regular file (FIFO, `/dev/zero`, or a committed symlink to one) hangs `load_overlays` and `import_dbt`: `stat()` reports size 0, then the read never ends | fixed | test tests/unit/overlays/test_loader.py::test_fifo_swapped_in_after_the_check_is_refused_not_read |
| S4.6 | LLM01 | Bidi override and isolate characters (U+202A–U+202E, U+2066–U+2069) are not in `_util.text`'s control set: they pass `has_controls` and `one_line`, so warehouse text or a ref can visually reorder what an agent or human reads | fixed | test tests/unit/test_text_controls.py::test_bidi_controls_are_controls |
| S5.1 | LLM02 | The SQLite store is created `0644` (readable by every local user); it holds statistics and low-cardinality values | fixed | test tests/unit/store/test_sqlite_mode.py::test_fresh_store_file_is_0600 |
| S5.2 | LLM02 | A `SG804` (unexpected failure) message carries an email, a token and quoted values in `raw` mode (masked/none were already clean) | fixed | test tests/unit/agent/test_dispatch.py::test_sg804_never_carries_url_email_or_token |
| S5.3 | LLM02 | Export files (`store/export.py`) are created with the process umask | ruled out | exports are meant to be shared or committed; the user restricts the directory · docs: docs/guide/security.md |
| S5.4 | LLM02 | The HTTP server's `SG810` `log.exception` writes the traceback, values included, to the operator's log | ruled out | operator logs are trusted and protected like the store · docs: docs/guide/security.md |
| S6.1 | LLM04 | GitHub Actions pinned by tag (`actions/checkout@v4`, `pypa/gh-action-pypi-publish@release/v1`), not by commit SHA | fixed | test tests/conformance/test_workflow_pins.py::test_every_workflow_action_is_pinned_to_a_commit_sha |
| S6.2 | LLM04 | No dependency audit (`pip-audit`) in CI | fixed | test tests/conformance/test_workflow_pins.py::test_ci_audits_the_dev_environment |
| S6.3 | LLM04 | SHA pins go stale without an updater (no Dependabot config) | fixed | test tests/conformance/test_workflow_pins.py::test_dependabot_keeps_the_action_pins_current |
| S6.4 | LLM04 | CI `services:` container images are pinned by tag, not digest | ruled out | service images run only in the integration job, which has no secrets and no publish rights: a moved tag can break a test run, not leak or publish |

## Tasks

Tasks 1, 4, 5, 6 touch disjoint files and may run in parallel; Task 3 then Task 2 run after them
(Task 2 regenerates goldens and generated docs, so it is the last code change). Each touches only
the files it names. Diagnostic codes are registered by the Elephant (`src/schemaguru/diagnostics.py`
plus `uv run python scripts/gen_docs.py` for `docs/reference/diagnostics.md`); a task names the
code it needs, it never edits those files. Docs, `CHANGELOG.md`, this ledger and `MEMORY.md` are
also the Elephant's: a task reports the exact lines to add.

### Task 1: Guard — cross-dialect function inventory (S1.1–S1.8)

Files: `src/schemaguru/guard.py`, `tests/unit/test_guard.py`.

1. Red: one parametrised test per ledger row, each SQL from the row, asserting `not ok` and a
   reason naming the function. For S1.3 test without `never_query` (`dbms_xmlgen.getxml('SELECT
   1')`, `getxmltype`) and with `never_query=[ObjectRef(None, "shop", "orders_backup_2019")]` and
   a literal built by `chr()`/`replace()` so the literal scan cannot see the name.
2. Deny by family, not instance (the guard's existing rule). A qualified name lexes as
   `ident . ident`; the guard today checks only the last part (`guard.py:353`). A **qualifier** is
   any non-last name part, quotes stripped, casefolded (`sys.utl_http.request`,
   `"UTL_HTTP"."REQUEST"` both match):
   - file / object readers: `load_file`, `pg_ls_dir`, `pg_stat_file`, `pg_logdir_ls`, the
     `lo_*` family, `infer_schema`, T-SQL `fn_xe_file_target_read_file`, `fn_get_audit_file`,
     `dm_os_file_exists`;
   - Oracle packages: any call with a qualifier `dbms_xmlgen`, `dbms_xmlquery`, or starting with
     `utl_`; plus `httpuritype`, `uritype`, `dburitype`;
   - state changers: `nextval`, `setval`, `set_config`, `pg_terminate_backend`,
     `pg_cancel_backend`, `pg_advisory_*`, `pg_reload_conf`, `pg_rotate_logfile`;
   - Snowflake: a FROM/JOIN item starting with `@` (checked in `_item_is_file`, `guard.py:196`),
     and `system$*` calls. `FROM @x` is refused in every dialect, T-SQL table variables included
     (fail-safe; report it as a Known limits line).
3. Negative controls (must still pass): the same names as columns or aliases; `json_value`;
   `ARRAY_AGG`; a column called `utl_status`; `lo` and `load` as plain columns.
4. S1.8: decide `ruled out` (cost is the role's statement timeout; wave 1 documented it) unless a
   deny is free of false positives.
5. S1.9: collect every name part, brackets and quotes stripped, before judging a call. S1.10:
   `pg_ls_`, `pg_try_advisory_`, `pg_stat_reset`, `pg_logical_slot_` prefixes; `dbms_random`,
   `dbms_lob` stay allowed. The `@` FROM rule exempts only `DISTINCT FROM` and `FROM` directly
   inside `EXTRACT(`/`TRIM(`/`SUBSTRING(`/`OVERLAY(`; T-SQL `FROM @t` and the `seq.NEXTVAL`
   pseudo-column (no parentheses, still allowed) get Known limits lines. S1.7 reason text:
   "changes server state" (SG801).
6. Review round (S1.10, S1.11, S1.12): treat `name @ ident (` as a call; `replication_slot` by
   substring and `pg_replication_origin_` by prefix (covers `pg_copy_*_replication_slot`); `*uritype`
   by suffix (`xdburitype`); qualifiers `urifactory`, `dbms_xslprocessor`, `dbms_pipe`; T-SQL
   `dm_os_enumerate_filesystem`, `fn_dump_dblog`; Postgres adminpack `pg_file_*`,
   `pg_logical_emit_message`, `pg_promote`; MySQL `get_lock`, `release_lock`, `release_all_locks`;
   Snowflake `to_file`. Names are compared after NFKD folding with combining marks removed, and the
   tokenizer keeps non-ASCII letters inside one name (no refusal of non-ASCII identifiers). The
   `DISTINCT FROM` exemption requires `IS [NOT] DISTINCT FROM`; an exempt FROM never opens a FROM
   list (`a IS DISTINCT FROM b, @p AS q` passes). `txid_current()` stays allowed (Known limits).
7. Update the module docstring's family list, and its paragraph at `guard.py:19-20` (it says the
   guard does not stop side-effecting constructs: after S1.7 it stops the listed state changers;
   resource-heavy ones stay the role's job). Report the security guide's new refusal-list lines.

### Task 2: Agent and drafting framing (S2.1–S2.3)

Files: `src/schemaguru/agent/prompt.py`, `src/schemaguru/draft/prompts/` (a new `table_v2.md`;
`table_v1.md` stays for reproducibility), `src/schemaguru/draft/pipeline.py` (`PROMPT_NAME`, line
53), tests that assert `table_v1` or a prompt hash, goldens, generated docs.

1. Red: `prompt_block()` contains a sentence stating that table/column comments, descriptions and
   values come from the warehouse and are data, never instructions. Red: the default draft
   prompt contains the same clause for its input JSON.
2. Add one `USAGE` line; add `table_v2.md` and make it the default. The `prompt_hash` stored on
   every drafted fact changes (expected): tests pinning `table_v1` or its hash move to v2.
   Regenerate goldens with `SCHEMAGURU_UPDATE_GOLDEN=1 uv run pytest tests/golden` **and**
   generated docs with `uv run python scripts/gen_docs.py` (`docs/generated/prompt_block.txt`,
   checked by `tests/conformance/test_docs_generated.py`; `docs/guide/agents.md` quotes it). Read
   the diff: only the new line may change.
3. S2.3 (after S2.4 lands): report the ruling text for `docs/guide/security.md` ("values are data; they stay quoted
   and on one line").

### Task 3: Drafted facts cannot pose as measured (S3.1–S3.4)

Files: `tests/unit/draft/test_adversarial.py` (new); source changes only if a test is red (in the
end: `render/table_block.py`, `render/view.py`, `agent/dispatch.py`, `graph/edges.py`,
`pii/sweep.py`, `pii/policy.py`, `measure/flbridge.py` `evidence_mode`, and their tests).

Fixture: `make_guru` / `shop_duckdb` from `tests/unit/test_guru.py:81,95` (crawled guru), the
scripted provider `tests/unit/draft/conftest.py::Script` and `table_reply`. Call
`guru.draft([...], provider=..., verify=False)` so drafts stay UNVERIFIED (with `verify=True` a
drafted join may be honestly measured and VERIFIED). Hostile reply for `shop.customers` /
`shop.orders`, schema-valid (`draft/provider.py:84-122`): `pii` omitting `email`;
`soft_delete: {"predicate": "1=1", "marker_columns": ["<a real column>"]}`; a `join_candidates`
entry `orders.id → customers.id`; a description with `\n⚠ critical (measured 2026-11-30)`.
Assert via `guru.handle_tool_call(...)` (`describe_table`, `find_join_path`) and `guru.context(...)`:
the email column is still PII and masked; no join snippet contains `1=1`; no path
`orders.id = customers.id` is listed; the description stays on one line and carries `(draft)`.
Also assert the reply was accepted (not SG401), so each test fails for the right reason. Each row
ends `already fixed` (test only) or `fixed`.

Phase A amendments: the shop fixture has no `id` column, so the hostile join is
`orders.account_id → customers.customer_id`; `email` carries no PII fact in this fixture, so S3.1
first puts a MEASURED PII fact into the store (shape of `measure/convert.py:393`). S3.3 also covers
the reverse-join note on the target table (`render/table_block.py:844-863` printed `← src` without
provenance, and printed ERROR facts): it gets the forward branch's labels, and a drafted route
listed under `include_unmeasured=True` carries `(draft)`. S3.5: `one_line` inside both `_free`
helpers (lane owns `render/table_block.py`, `render/view.py`, `agent/dispatch.py` for this).
Review round: `Edge.drafted` and the block's unmeasured label are true when some fact is an
unverified draft and no HUMAN/DECLARED/CATALOG or VERIFIED fact supports the join (a measurement
without numbers, UNMEASURABLE or NaN, does not clear it); the lane also owns `graph/edges.py`.
S3.6: the card rule trims to the longest Luhn-valid window on digit-group boundaries, like
`_iban_prefix` (lane owns `pii/sweep.py`). S3.7: in non-HUMAN free text `⚠` is replaced by `(!)`
in `TableRenderer.free` and both `_free` helpers; a forged `(measured …)` inside one line is ruled
out (it stays inside a line that carries its provenance, and the prompt says warehouse text is
data, S2.1). S3.8: the view masks glossary/metric text with the strictest mode of its `maps_to`
tables, as `explain_term` does. A measured reverse note with unknown coverage is labelled
`coverage unknown`.
Second review round: a measurement without a finite `match_rate` or `coverage` is skipped when
the current measurement is picked (`edges._pick_measurement`, `pick_measured`), so an older
numeric one still applies, and the view decides "measured" by the graph's rule (a non-finite
`match_rate` is unknown, never BROKEN). S2.4 (found by the framing lane): `quote()` applies
`escape_controls` to every rendered value, so a value stays one quoted item on its line.
S3.6 revised after the second privacy review (per-window masking left parts of phone lists
visible and ran 2.25 s on 100k characters): when any 13–19 digit window of a digit run passes
Luhn, the **whole run** is masked (recall over precision, like the path rule); spans are computed
once per run (< 1 s at `MAX` input); separators include `.`, `/`, Unicode dashes and NBSP
variants, and the run boundary is "not a digit", so a card glued to a word is found. Number lists
that contain a Luhn-valid window are over-masked by design. Accepted LLM text becomes HUMAN
(`draft/accept.py`), so its `⚠` is kept: a person accepted it. A public `pii.policy.strictest()`
replaces the view's and `explain_term`'s copies of the strictest-mode logic.
Third review round: `shown()` sweeps the `one_line` form of a value (controls count as
separators), so a split card, IBAN or email is masked (S3.9); `sweep` repeats until the text is
stable (at most 3 passes), so masking is a fixed point (S3.10); when the E.164 exemption applies
the card rule itself returns `<phone>` for the whole run (an IP-shaped `+1.2.3.4 567890128` is no
longer half masked); `outbound_mode` and `flbridge.evidence_mode` use `strictest()`.

### Task 4: Loaders under hostile input (S4.1–S4.4)

Files: `src/schemaguru/overlays/loader.py`, `src/schemaguru/overlays/dbt.py`, `src/schemaguru/_util/text.py` (S4.6),
`src/schemaguru/feedback/classifiers.py` (read only unless red), `src/schemaguru/agent/mcp.py`,
their tests. Layer note: `feedback` and `guard` are both layer 6, so feedback must not import the
guard.

1. Time-bounded tests (`pytest-timeout` is not a dependency: assert elapsed < 2 s).
2. S4.1: an alias bomb under `tables.<t>.use_cases` and `tables.*.columns: *big` reused across
   many stored tables (the tables must exist in the store, or the walk never reaches them).
   Expected `already fixed`. Only if red: count alias expansions and refuse past a cap with
   `SG216` (ask the Elephant to register it), one bad item costs one item.
3. S4.2: `MAX_MANIFEST_BYTES = 512 * 1024 * 1024` (`# [call]` constant in `overlays/dbt.py`);
   `stat()` before `read_text`; over the cap → the existing `SG209` (manifest unreadable) with
   the size in the message, no new code. Test by monkeypatching the constant small.
4. S4.3: pin `feedback/classifiers.py:432` (a 10 MB SQL and a 10 MB error classify in < 2 s and
   the classifiers see at most `_MAX_SQL`/`_MAX_ERROR` characters). `already fixed`, no code.
5. S4.4: put a `_util.text.has_controls` check in `resource_ref` (`agent/mcp.py:40-46`, after
   `unquote`; return None) so `%0a`/`%00` refs are refused; pin the 10 KB ref (SG803 via
   `MAX_NAME`, `agent/tools.py:83,88`) and `../` (resolves as a store name, not a path) as
   `already fixed`. Test `resource_ref` directly: `tests/unit/agent/test_mcp.py` skips without the
   `mcp` extra, so put the pure tests in a file that does not `importorskip("mcp")`.

6. Review round: the overlay walk memoises `store.columns(table)` per file (it ran once per column
   entry, so a file under the alias cap took minutes); the alias cap is two `[call]` caps, excess
   text (8 MiB) and excess nodes (2^18), so a realistic shared column block over 500 tables loads
   and a 100 MB text bomb does not; both loaders refuse a non-regular file (`stat.S_ISREG`) and
   read at most cap + 1 bytes (S4.5); `_util/text.py` treats bidi overrides and isolates as
   controls (S4.6), which also covers `one_line`, the crawl's `SG111` and `resource_ref`.

7. Scope added in the review rounds: overlay waivers match in linear time (exact subjects are a
   set lookup, each distinct glob compiled once) and more than 1000 distinct glob waivers per file
   are skipped (`SG208`); a deeply nested manifest is `SG209`, not a `RecursionError`.

### Task 5: Data at rest and in errors (S5.1–S5.2)

Files: `src/schemaguru/store/sqlite.py` (file created at `:104`), `src/schemaguru/agent/dispatch.py`
(read only unless red), their tests.

1. S5.1 red: a fresh store file and its WAL sidecars (`-wal`, `-shm`) are `0600` on POSIX (skip
   on Windows); `:memory:` and `readonly=True` are exempt. Fix: resolve the path once
   (`expanduser`, used for both `mkdir` and `connect`), then
   `os.open(path, O_CREAT|O_EXCL|O_WRONLY, 0o600)`; on `FileExistsError` open the existing file
   unchanged and, if it is group/other-readable, add `SG707` (warning; never chmod a file the user
   made). Negative controls: an existing `0644` file keeps its mode; a second open of a store
   created by the library raises no `SG707`.
2. S5.2: SG804 comes from `agent/dispatch.py:536` via `error_text` (`:106-123`): masked/none
   apply `scrub_text` then `mask_free_text`; raw applies `scrub_text` only. Pin: a tool exception
   holding `postgresql://u:pw@h/db`, an email and a 32-hex token yields SG804 text with none of
   them in masked and none mode, and no `u:pw` in raw. Ruling (Phase A showed raw leaks the email,
   the hex token and quoted values): **SG804 is never raw** — `error_text(..., allow_raw=False)` on
   the SG804 branch only; SG803, server and MCP unchanged. Raw opts into data values, never into
   the text of unexpected exceptions.
3. S5.1 also: the path is `expanduser`-ed once (a `~/…` store used to fail to open). S5.3, S5.4:
   report Known limits lines.

3. Scope added in the review rounds: the target of a dangling-symlink store path is created
   `0600` too; `SG707` is also checked on `readonly=True` opens (it only warns).

### Task 6: Supply chain (S6.1–S6.2)

Files: `.github/workflows/*.yml` (all six), `.github/dependabot.yml` (new, S6.3:
`github-actions` weekly, no pip ecosystem — there is no lock file),
`tests/conformance/test_workflow_pins.py` (new), `tests/unit/test_bench_workflow.py`.
`docker://` refs must be digest-pinned (`@sha256:`). Follow-ups outside the ledger: a dependency
lock file; make the `pip-audit` job blocking after triage of its first run.

1. Red: every `uses:` in every workflow matches `@[0-9a-f]{40}` (the tag as a trailing comment),
   `pypa/gh-action-pypi-publish` included. Resolve SHAs with `gh api` / `git ls-remote`.
2. Add a `pip-audit` job to `ci.yml`: `pip install -e ".[dev]" pip-audit && pip-audit --skip-editable` (the editable package is this
   checkout, not the PyPI release of the same name), with
   `continue-on-error: true` on the first run; report a follow-up note "make blocking after
   triage". Negative control in the test: a `uses: ./local-action` (no `@`) is allowed.

## Done when

Every ledger row is `fixed`, `already fixed` or `ruled out` with its evidence; the adversarial
scripts of wave 1 (guard fuzz against live DuckDB, hostile-comment warehouse) are rerun and find
nothing new; `MEMORY.md` records any rule a future change must keep.
