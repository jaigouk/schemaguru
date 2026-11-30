# MEMORY - durable decision log

Each entry has the form:

```
## YYYY-MM-DD - decision
Why: the reason the decision was made.
How to apply: what to do (or not do) because of it.
```

Newest entries go at the bottom. The Elephant owns this file; amend the spec first, then
record the change here.

## 2026-11-24 - Approach A (library + local store + human YAML overlays), with C (server) optional
Why: a library with a local store is the smallest thing that serves an agent well and is easy
to adopt; human-edited YAML overlays give reviewable, diffable overrides. A server is useful for
teams but must not be required.
How to apply: the core is a Python library with a SQLite default store. Server mode (layer 8,
extra `server`, Postgres store) exposes the same API over HTTP and never adds behaviour the
library lacks.

## 2026-11-24 - Depend on FactLang, including its spec Amendments A (section 18) and B (section 19)
Why: SchemaGuru must never write measurement SQL. FactLang owns dialects, connectors, claims and
verdicts. Amendment A adds the primitives SchemaGuru needs (raw measurement, top-k values,
composite join keys, cost estimate, filter/join rendering, guarded metadata SQL). Amendment B adds
sampled measurement for very large tables.
How to apply: depend on `factlang>=0.1.2,<0.2`; FactLang comes from PyPI via that pyproject pin.
If a primitive is missing, register it through FactLang's public API, never emit SQL strings.

## 2026-11-24 - The LLM drafts meaning; a human always wins
Why: LLM descriptions are useful drafts but can be wrong; measured facts and human overlays are
the source of truth.
How to apply: precedence is overlay over measured over drafted. Measured types are stated next
to human notes, never by deleting them. Expectations are alarms and are never auto-edited.

## 2026-11-24 - LLM sample values are masked by default
Why: sending real cell values to a third-party model is a privacy decision the owner must opt
into.
How to apply: the default sample mode masks values; raw values need explicit opt-in; `none`
sends no values at all. PII shape detectors drive masking; idempotence is property-tested.

## 2026-11-24 - Large tables are measured on a representative sample; small tables exactly
Why: exact probes on terabyte tables are too slow and costly, while a `LIMIT` "sample" once
overstated a rate more than threefold.
How to apply: small tables exact; large tables key-hash or block sampled through FactLang
Amendment B, never `LIMIT`. Sampled numbers are `ESTIMATED`, labelled, never compared with
exact ones and never `VERIFIED`; a sample may refute but not confirm.

## 2026-11-24 - Standalone library, no reference to its origin
Why: SchemaGuru generalises lessons from an internal predecessor schema layer, but it must carry
no private code, names, datasets or table names.
How to apply: use only the generic shop domain (customers, orders, order_items, products,
payments, events, accounts, users, sessions). The `denylist` CI job and
`tests/architecture/test_denylist.py` enforce this from the secret `SCHEMAGURU_DENYLIST`.

## 2026-11-24 - FactLang seam rule
Why: FactLang is being built concurrently; isolating it behind three modules lets everything
else be tested with fakes and keeps the surface that must track FactLang small.
How to apply: only `measure/flbridge.py`, `catalog/executor.py` and `render/fragments.py` import
`factlang`; the rest uses the protocols `MeasureBackend`, `MetadataExecutor`,
`FragmentRenderer`. Seam integration tests carry `@pytest.mark.factlang` and skip until the
capability exists. `test_factlang_seam` enforces it.

## 2026-11-24 - Coverage omits the three FactLang seam modules until Task 25
Why: they cannot execute before FactLang ships the capabilities they call, so counting them
would force fake coverage or a lowered gate.
How to apply: `pyproject.toml` omits them (marked TODO); the 90% gate otherwise applies.
Task 25 removes the omission together with the remaining factlang skips.

## 2026-11-24 - Fact identity excludes everything measured
Why: re-measuring a join, rate or count must update the same fact (same id), not mint a new one.
How to apply: `KindSpec.identity_fields` is `None` (whole value; meaning/human kinds) or a tuple of
payload keys (possibly empty). Built-ins: JOIN, NULL_RATE, ROW_COUNT, DISTINCT `()`; FRESHNESS `("column",)` (one fact per column);
VALUES `("case_sensitive","split")`; TYPE_NOTE `("stored_as","means")`; PII `("category",)`;
PRIMARY_KEY `("columns",)`; SOFT_DELETE `("predicate",)`. JOIN ids also include `cast_to` (`JoinRef.identity_key()`). The id is `stable_hash([kind, subject,
provenance, identity])` and is always computed, never supplied.

## 2026-11-24 - MEASURED fact ids carry the method class (exact | sampled)
Why: a newer sampled measurement of one subject overwrote the older exact one (same id), and a
sample may refute but never replace an exact number (spec 8.5, 8.6).
How to apply: `Fact.make` appends `method_class(method, status)` (`"error"` for an ERROR fact,
`"sampled"` iff the method starts with `sampled:`, else `"exact"`) to the id input for MEASURED
facts only, so a failed probe never replaces the last good measurement. `knowledge.resolve`
treats ERROR facts as warnings only: never the pivot, superseder, primary or observed while a
non-error fact exists. A missing identity field
now raises `ValueError` (present-but-`None` is fine): write `"split": None`, `"means": None`.

## 2026-11-24 - Measurement: plan, price, sample, admit, measure, convert (Task 6)
Why: spec 8; SchemaGuru never writes measurement SQL.
How to apply: `measure.scheduler.Scheduler` per table: `plan_table` -> `backend.estimate` (catalog
bytes as `heuristic` fallback) -> `choose_sample` -> `BudgetGuard.admit` -> one `measure` batch ->
`to_facts` -> `put_facts`; enum discovery (`TopValues`) is a second phase gated on the measured
distinct <= `enum_max_distinct`. A large table's row count is a CATALOG fact from stats, never
MEASURED. A failed/over-budget *heuristic or LLM* join candidate leaves no JOIN fact (diagnostic
only); a declared one gets an ERROR fact. Unit tests use `tests/unit/measure/fake_backend.py`
(DuckDB SQL in tests only; `system` rendered as seeded bernoulli). Codes SG301-SG305.

## 2026-11-24 - Measurement budget is committed, not just spent (Task 6 fix round 1)
Why: the scheduler admits a whole phase before measuring, so checking only spent bytes let five
10-byte probes through a 10-byte total; the drainer made a new budget every loop.
How to apply: `BudgetGuard` counts admitted-but-unrecorded known costs; a probe costing more than
the whole total is `over_probe` (SG301, not re-queued); unknown spend is ledgered as
`measure.unknown_bytes`, never 0. `BackgroundDrainer` holds one guard for its life and backs off
after SG302. Any exception in `Scheduler.run` re-queues the unmeasured tables before propagating.

## 2026-11-24 - Unknown-cost probes are charged pessimistically; shared budgets refill per period
Why: an unknown cost added 0, so a shared 100-byte guard admitted 5000 unknown-cost probes.
How to apply: `BudgetGuard` charges an unknown cost at `max_bytes_per_probe` (else the total,
never more than the total) for admission and the committed total, and ledgers it under
`measure.unknown_bytes` (count + charge). `Budget.period_s` (default 86400, `None` = lifetime)
refills a shared guard's total; `MeasureReport.bytes` uses `lifetime_spent_bytes` deltas.

## 2026-11-24 - Scoping reads the store by index only; store schema version 2 (Task 13)
Why: scoping must stay fast at 500k tables (spec 12.4) and agents type bare table names.
How to apply: `facts_for` filters kinds in SQL (index `facts_subject_kind`); bare names resolve
via `Store.tables_named` (column `tables.name_lower`), never by suffix-matching in `resolve`;
embedding vectors live in `table_embeddings` (float32, keyed `(model, table)`, `doc_hash`).
`scope.fit` reserves every kept table's NAME_ONLY cost before giving richer levels, so detail
degrades before tables drop. `TableRenderer.render(ref, level)` is the render-layer contract;
LITE columns come from `scope.lite_columns`. Retrieval writes nothing; enqueueing `Scope.unmeasured`
for lazy measurement is the host's job.

## 2026-11-24 - Rendering (Task 14): shared primitives below layer 6; views budget separators
Why: scope and render are both layer 6 and may not import each other, yet rendering needs the
detail levels, the LITE column rule and the token counter; and `fit()` does not count separators.
How to apply: `DetailLevel` lives in `model/detail.py`, `lite_columns`/`LITE_MAX_COLUMNS` in
`knowledge/columns.py`, `TokenCounter`/`CharTokenCounter` in `_util/tokens.py`; `scope` re-exports
them unchanged. `render.ViewRenderer` is the `TableRenderer`: `render(ref, level)` returns the block
plus its separator, and `table_budget(budget, counter)` reserves the always-on blocks (global
pitfalls, never-query, legend, a max-width "Not shown" line); `SG504` when those alone exceed the
budget. Stable blocks come first; the legend appears iff a `⚠` does; join paths list hazard
refusals (hub pivot, waypoint rules) as `⚠` lines so listed routes are never chained through a hub
silently. A DRAFTED fact is tagged `(draft)` unless VERIFIED, whatever its status. Goldens:
`SCHEMAGURU_UPDATE_GOLDEN=1 pytest tests/golden`, then read the diff. `overlays.check_filter_syntax`
cannot call `render.fragments.validate_filter` (layer 3 below 6); its TODO stays for the facade.

## 2026-11-24 - Rendering applies the value policy itself (Task 14 fix round 1)
Why: a PII-tagged column's stored values reached the agent verbatim; masking at storage alone is
one line of defence.
How to apply: every rendered value goes through `ValuePolicy.for_table` (`Config.sampling`):
`masked` masks all values of a PII-tagged column (any provenance) and any detector hit elsewhere;
`none` shows counts only (marker values and freshness maxima included); `raw` only by opt-in. Only
a VERIFIED, or HUMAN/DECLARED uncontradicted, live-rows filter goes into a join snippet; anything
else is listed as `-- ... omitted`. Path headers say "support" (weakest directional hop); column
lines keep "match" and "coverage". Hub hazard lines are never budgeted away and
`table_budget(..., tables=candidates)` reserves them. Rates never print 100%/0% unless exact.

## 2026-11-24 - Rendering: outbound sweep and free-text masking (Task 14 fix round 2)
Why: personal data reached views through free text (reasons, predicates, descriptions,
pitfalls, glossary, never-query reasons) and through partly masked values of PII columns.
How to apply: on a PII-tagged column a rendered value is one whole shape token or `<masked>`.
Free-text fields go through `pii.mask_free_text` (never identifiers); SQL predicates through
`pii.sweep` (`none`: every quoted literal becomes `?`, in snippets too, and in probe reasons).
Every built-in profile and every view ends with a `pii.sweep` over its final text unless the
policy is `raw`. The count of masked items is an `SG505` info diagnostic, never in the text.

## 2026-11-30 - Warehouse text is untrusted: one line per item, hostile names not crawled
Why: an adversarial pass (OWASP LLM Top 10, LLM01) showed a `COMMENT ON` holding line breaks
forged view lines (a fake `⚠` hazard, a fake measured join), and a table name with a line break
did the same in `search_tables`; the guard let DuckDB `json_execute_serialized_sql` reach a
never-query table through `concat()`, and `sniff_csv` read a file.
How to apply: every free text goes through `TableRenderer.free`, which calls
`_util.text.one_line` first (all modes, raw too); `ident` escapes controls as `\uXXXX`. The crawl
skips any table or column whose name holds a control character (`SG111`, a note, one bad item
costs one item); `canonical()` stays the exact identity and is never escaped. New text-SQL or
file-reading functions join `guard._TEXT_SQL_FUNCTIONS` (or a family) with a red-first test.

## 2026-11-30 - Wave 2 plan amended after a cold read
Why: a fresh reviewer could not build several rows as written: S4.3's fix crossed the layer rule
(`feedback` and `guard` are both layer 6) and the cap already existed; Task 3's hostile draft was
not schema-valid (it would fail as SG401, passing for the wrong reason) and `verify=True` could
honestly verify the drafted join; S1.3's description was wrong; codes and regeneration steps were
missing.
How to apply: ledger rows carry evidence in the 0.2.0 grammar. A guard "qualifier" is any non-last
name part, unquoted and casefolded. Diagnostic codes are registered only when a code path emits
them (the registry is checked against the source); a size cap on a file that already has an
"unreadable" code reuses that code. Hostile-draft tests use a schema-valid reply, `verify=False`,
and also assert the reply was accepted.

## 2026-11-30 - Wave 2 rows added during the lanes
Why: Phase A reproductions found holes the plan did not list (T-SQL bracket calls bypassing every
guard family; SG804 raw-mode leak; unpinned updater) and two surfaces to rule on (export file mode,
server traceback logging).
How to apply: SG804 text never uses raw mode. The guard judges a call on all its name parts with
brackets and quotes stripped. New rows go into the ledger before the lane that closes them is
reviewed, so reviewers check against the real task text.

## 2026-11-30 - Workflow actions are pinned by commit SHA
Why: a tag or branch (`@v4`, `release/v1`) can be moved to new code; CI and the PyPI publish run
whatever it points to (OWASP LLM04).
How to apply: every `uses:` is a full lowercase 40-hex commit SHA plus a trailing `# vX.Y.Z` tag
comment (resolve annotated tags to the commit, `^{}`); `docker://` refs are digest-pinned; `./`
local actions are exempt. Dependabot updates them. Enforced by
`tests/conformance/test_workflow_pins.py`.

## 2026-11-30 - Store files are private; SG804 is never raw
Why: the SQLite store was created 0644 (statistics and low-cardinality values readable by every
local user), and a raw-mode SG804 echoed emails, tokens and values from exception text.
How to apply: every SQLite store file goes through `SQLiteStore._create_private` (`O_EXCL`,
`0600`; a dangling symlink's target too) before `sqlite3.connect`. Never chmod an existing user
file and never call `os.umask`: report `SG707`. SG804 text goes through
`error_text(..., allow_raw=False)`; raw value mode never applies to unexpected exception text.

## 2026-11-30 - The guard judges every name part, folded
Why: wave 2 showed the guard looked only at the token before `(`: qualifiers (`dbms_xmlgen.`),
T-SQL bracket calls (`[sys].[fn](`), Oracle remote calls (`fn@link(`) and accented or invisible
spellings (`LOAD_FİLE`) all bypassed every denied family.
How to apply: a deny covers a call's last name part and every qualifier, bare, quoted, bracketed
or backticked; `name@link(` (quoted or chained) is a call. Names are compared through `_fold`
(NFKD, combining marks and Cf characters dropped, dotless ı → i, casefold) on both sides; `_fold`
and `_is_name_char` must agree. New vendor functions join a family (`_TEXT_SQL_FUNCTIONS`,
prefix/suffix sets, `_STATE_*`, `_DENIED_QUALIFIERS`) red first. A FROM/JOIN item starting with
`@` is a stage; the only `@`-parameter exemptions are `IS [NOT] DISTINCT FROM` and FROM directly
inside `EXTRACT(`/`TRIM(`/`SUBSTRING(`/`OVERLAY(`.

## 2026-11-30 - Operator file loaders are bounded and linear
Why: wave 2 showed a 50 KB overlay alias bomb produced a 100 MB fact, small files took minutes
(store reads and glob scans per entry), FIFOs hung both loaders, and a deeply nested manifest
raised `RecursionError` out of `import_dbt`.
How to apply: any YAML loader checks alias expansion (`_alias_excess`, text and node caps) before
walking; per-entry store reads and glob scans are memoised per file or importer; files are read
through `overlays.loader._read_regular` (type checked on the open descriptor, at most cap + 1
bytes); parse calls catch `RecursionError`. URI or ref parsers check `has_controls` after decoding
and before stripping. `_util.text._CONTROL` includes the bidi overrides and isolates.

## 2026-11-30 - Values, free text and drafts are confined; masking is a fixed point
Why: wave 2 showed a warehouse value with a line break forged a `⚠` line (values were quoted but
not escaped), drafted glossary text kept line breaks, a drafted join lost its `(draft)` tag next
to a numberless measurement, and the card mask let a card next to another number through.
How to apply: every rendered value goes through `quote()` (which applies `escape_controls`);
every free text goes through `untrusted_text(text, human=...)` / `free`, which one-lines it and
turns `⚠` into `(!)` unless the provenance is HUMAN. A join's draft tag comes from
`graph.edges.join_drafted(eff.all)`, never from the primary alone; a JOIN measurement without a
finite match rate or coverage is never the current one (`join_numberless`). The card rule masks
whole digit runs (never trim back to a window); `sweep_detail` repeats to a fixed point (≤ 3
passes). Combine value modes only through `pii.policy.strictest` (fails closed). Never edit a
shipped drafting prompt: add `table_vN.md` and move `PROMPT_NAME`.
