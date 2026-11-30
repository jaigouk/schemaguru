"""Read-only SQL guard helper (layer 6, spec 16.4). It judges text; it never executes.

This is a conservative DENY-LIST over text, NOT a sandbox. It is dialect-agnostic and refuses
whatever it cannot read the same way in every dialect: the SQL is lexed by a baseline lexer and
by each single dialect option (``#`` or ``//`` comments, ``--`` needing ASCII whitespace after
it, a lone CR ending a comment, ``$tag$`` strings, triple quotes, Oracle ``q'[...]'``, nested
``/* */``, backslash escapes, ``[ident]``), and every character must fall in the same class -
code, string-or-comment, or identifier - with every string, comment and quoted identifier
spanning exactly the same text. The one tolerated difference is a ``[...]`` region over baseline
code whose content has no quote, comment marker or ``;`` (array subscripts like ``x[1]`` and
``arr[OFFSET(0)]``). Anything else is refused as "ambiguous across SQL dialects"; since no single
option changes the lexing, no combination of options can either (see
:mod:`schemaguru._util.sqltext`). By design this refuses some valid dialect-specific SQL (``#``
comments, ``$$`` strings, ``x['key']``, triple quotes). ``U&`` escapes, backslashes in quoted
identifiers and ``/*!`` / ``/*M!`` executable comments are refused outright. Everything else is
checked once, on the agreed lexing: one statement, SELECT/WITH first, no DML/DDL keyword, no
function that runs SQL or opens a table or file named by text.

It refuses the listed functions that change server or session state from a SELECT (``nextval``,
``setval``, ``set_config``, ``pg_terminate_backend``, ``pg_cancel_backend``, ``pg_advisory_*``,
``pg_try_advisory_*``, ``pg_reload_conf``, ``pg_rotate_logfile``, ``pg_switch_wal``,
``pg_create_restore_point``, ``pg_stat_reset*``, ``pg_notify``, every ``*replication_slot*``
function, ``pg_logical_slot_*``, ``pg_replication_origin_*``, ``pg_logical_emit_message``,
``pg_promote``, MySQL ``get_lock``, ``release_lock``, ``release_all_locks``), but not the
Oracle/Snowflake sequence pseudo-column ``seq.NEXTVAL`` (no call; the same text is a column) nor
``txid_current()`` (it assigns a transaction id; accepted limit). It does not stop
resource-heavy reads (``pg_sleep``, a cross join of large ranges, ``numbers(1e12)``): cost is
not a name it can deny, so the host must run queries under a read-only database role with a
statement timeout.

``never_query`` is BEST-EFFORT, meant to keep a COOPERATIVE agent away from a table; it is not
isolation from an adversarial one, which needs warehouse permissions (a read-only role that
cannot see the table). It is enforced by name: any identifier outside a string or comment whose
text equals the banned table's last name part (case-insensitively, quoted or not) refuses the
SQL, wherever it appears and whatever catalog/schema qualifies it; so does any string literal
containing that name, after joining literals separated only by whitespace, comments or ``||``
(dynamic SQL is built from strings). Escape sequences inside literals are not decoded. Functions
that run SQL from text (``query_to_xml``, ``ts_stat``, DuckDB ``query``, ``dblink*``, ...) and
functions that read files, URLs or foreign databases are refused whatever their arguments,
because they reach data without naming it as a catalog table. They are denied by name FAMILY,
not instance: a call whose last name part (after quoting, ``[..]`` bracketing and
qualification) is ``read_*``, ``query_*``, ``dblink*``, ``*_scan``, ``*_execute``, ``*_query``,
``*_metadata``, ``glob``, ``external_query``, ``*cluster`` (``urlCluster``, ``s3Cluster``,
``icebergCluster``, ...), ``iceberg*``, ``deltalake*``, ``hudi*``, ``paimon*``, ``*_attach``
(``postgres_attach``), ``*uritype`` (Oracle ``httpuritype``, ``dburitype``, ``xdburitype``),
Postgres ``lo_*`` (large objects), ``pg_ls_*`` and adminpack ``pg_file_*``, Snowflake
``system$*`` and ``build_*_file_url``, a ClickHouse/DuckDB table function (``file``, ``url``,
``s3``, ``remote``, ``postgresql``, ``jdbc``, ``odbc``, ``executable``, ``merge``, ``cosn``,
``oss``, ...), an environment/secret reader (``getenv``, ``duckdb_secrets``, ``which_secret``,
``current_setting``) or a listed name (``pg_read_file``, ``pg_stat_file``, ``pg_logdir_ls``,
``ts_stat``, MySQL ``load_file``, DuckDB ``json_execute_serialized_sql``, ``sniff_csv``,
``parquet_schema``, ``st_read*``, T-SQL ``fn_xe_file_target_read_file``, ``fn_get_audit_file``,
``dm_os_file_exists``, ``fn_trace_gettable``, ``dm_os_enumerate_filesystem``,
``fn_dump_dblog``, Oracle ``bfilename``, Snowflake ``infer_schema``, ``directory``,
``get_presigned_url``, ``get_stage_location``, ``get_absolute_path``, ``get_relative_path``,
``to_file``, ...). A call is also refused when any QUALIFIER (a non-last name part, unquoted,
folded) is an Oracle package or type that runs SQL by text, reads files or reaches the network:
``dbms_xmlgen``, ``dbms_xmlquery``, ``dbms_sql``, ``dbms_ldap``, ``dbms_xslprocessor``,
``dbms_pipe``, ``urifactory``, ``utl_*`` (``utl_http``, ``utl_inaddr``, ``utl_file``),
``*uritype`` (``dbms_random``, ``dbms_lob`` pass). A name followed by ``@link`` then ``(`` is a
call (Oracle remote call ``pkg.fn@link(``, ``fn@"LNK"(``, ``fn@link.example.com(``,
``fn@lnk@inst(``; each link part bare or quoted). Names are compared after NFKD folding with
combining marks and format characters (Cf: soft hyphen, ZWJ, ZWNJ, ZWSP, word joiner, BOM)
removed, dotless ``\u0131`` read as ``i``, and casefolding (``LOAD_F\u0130LE``,
``LOAD_F\u00cdLE``, ``LOAD_F\u0131LE``, ``LOAD_FI\u00adLE`` and fullwidth letters all read
``load_file``; never-query names and literals are folded the same way), and a non-ASCII letter,
digit, combining mark or format character stays inside the name it touches, so non-ASCII
identifiers are names, not refused. Accepted limit: look-alike letters from other scripts
(Cyrillic ``\u0456``, Greek ``\u03bf``) are not folded, so ``LOAD_F\u0456LE(`` passes.
The standard SQL/JSON functions
``json_query``, ``json_value`` and ``json_exists`` are carved out. A user UDF whose name matches
a family is refused by design; the same names used as columns or aliases (not called), or
declared (``WITH file(a) AS``, ``t AS input(a, b)``), are fine. A string literal directly after
``FROM`` or ``JOIN`` (DuckDB's file/URL-as-table, ``FROM '/etc/passwd'``) is refused. A
path-like quoted identifier as a FROM/JOIN item, or as any part of its qualified name
(contains ``/`` or ends ``.csv``/``.parquet``/``.json``/``.avro``/``.orc``/``.gz``/``.bz2``/...;
DuckDB replacement scan) is refused, as is a
parenthesised or ``E''``/``N''``-prefixed literal there. A FROM/JOIN item starting with ``@``
(a Snowflake stage: ``@s/f.csv``, ``@~``, ``@%t``) is refused, except after ``IS [NOT] DISTINCT
FROM`` and directly inside ``EXTRACT(``/``TRIM(``/``SUBSTRING(``/``OVERLAY(``, where ``@name`` is
a bind parameter; such a FROM never opens a FROM list (``a IS DISTINCT FROM b, @p AS q`` passes,
``SELECT DISTINCT FROM @stage`` is refused). Accepted limits: ``substring(x FROM 'regex')`` is
refused (fail-safe), a T-SQL table variable or table-valued parameter (``FROM @t``) is refused
like a stage, and ``ARRAY['a','b']`` is refused as ambiguous because T-SQL reads ``[..]`` as an
identifier (use ``ARRAY('a','b')`` where supported, or a parameter). The
deny-list stays BEST-EFFORT: an unlisted vendor function passes, and adversarial isolation needs
warehouse permissions (a read-only role). The
``dialect`` argument is reserved.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Collection
from dataclasses import dataclass

from schemaguru._util.sqltext import Tok, agreed_lex, blank, tokenize
from schemaguru.model.refs import ObjectRef

MAX_SQL_CHARS = 100_000  # [call] generous for generated SQL, small enough to bound scanning
_ALLOWED_FIRST = frozenset({"SELECT", "WITH"})
_FORBIDDEN = re.compile(
    r"\b(INSERT|UPDATE|DELETE|MERGE|CREATE|ALTER|DROP|TRUNCATE|GRANT|REVOKE|COPY|CALL|EXECUTE"
    r"|ATTACH|DETACH|PRAGMA|VACUUM|INTO)\b",
    re.IGNORECASE,
)
_UNICODE_ESCAPE = re.compile(r"(?<![\w$])U&[\"']", re.IGNORECASE)
_STRING_RUN = re.compile(r"q+")
# functions that run SQL or open a table given as TEXT
_TEXT_SQL_FUNCTIONS = frozenset(
    {
        "query_to_xml",
        "query_to_xml_and_xmlschema",
        "query_to_xmlschema",
        "table_to_xml",
        "table_to_xml_and_xmlschema",
        "table_to_xmlschema",
        "cursor_to_xml",
        "query_table",
        "query_table_function",
        "schema_to_xml",
        "schema_to_xmlschema",
        "schema_to_xml_and_xmlschema",
        "database_to_xml",
        "database_to_xmlschema",
        "database_to_xml_and_xmlschema",
        "ts_stat",
        "ts_rewrite",
        "query",
        "pg_read_file",
        "pg_read_binary_file",
        "pg_stat_file",
        "pg_logdir_ls",
        "load_file",  # MySQL
        "read_text",
        "read_blob",
        "exec",
        "execute",
        "sp_executesql",
        "openquery",
        "openrowset",
        "opendatasource",
        # DuckDB: runs a SELECT given as (serialised) text; reads a file's header/schema/filters
        "json_execute_serialized_sql",
        "sniff_csv",
        "parquet_schema",
        "parquet_bloom_probe",
        # T-SQL file readers
        "fn_xe_file_target_read_file",
        "fn_get_audit_file",
        "dm_os_file_exists",
        "fn_trace_gettable",
        # Oracle: file and URI readers (the URI types are also denied as qualifiers)
        "bfilename",
        "httpuritype",
        "uritype",
        "dburitype",
        "dm_os_enumerate_filesystem",
        "fn_dump_dblog",
        # Snowflake: stage files, listings and URLs to them
        "to_file",
        "infer_schema",
        "directory",
        "get_presigned_url",
        "get_stage_location",
        "get_absolute_path",
        "get_relative_path",
    }
)
# Families, not instances: a CALL whose last name part matches is refused (user UDFs too).
_TEXT_SQL_PREFIXES = (
    *("dblink", "read_", "query_", "iceberg", "deltalake", "hudi", "paimon"),
    "st_read",  # DuckDB spatial: st_read, st_read_meta, st_readosm, st_readshp
    *("lo_", "pg_ls_"),  # Postgres large objects (lo_get, lo_open, lo_import), directory lists
    "pg_file_",  # Postgres adminpack: pg_file_read, pg_file_write, pg_file_unlink, ...
    "system$",  # Snowflake system functions
)
_TEXT_SQL_SUFFIXES = (
    *("_scan", "_execute", "_query", "_metadata", "cluster", "_attach"),
    "uritype",  # Oracle URI types: httpuritype, dburitype, xdburitype, uritype
)
# functions a read-only SELECT may call that change server or session state
_STATE_FUNCTIONS = frozenset(
    {
        *("nextval", "setval", "set_config", "pg_notify"),
        *("pg_terminate_backend", "pg_cancel_backend", "pg_reload_conf", "pg_rotate_logfile"),
        *("pg_switch_wal", "pg_create_restore_point", "pg_logical_emit_message", "pg_promote"),
        *("get_lock", "release_lock", "release_all_locks"),  # MySQL named locks
    }
)
_STATE_PREFIXES = (
    *("pg_advisory_", "pg_try_advisory_", "pg_stat_reset", "pg_logical_slot_"),
    "pg_replication_origin_",
)
# Oracle packages and types that run SQL by text, read files or reach the network: a call any
# of whose QUALIFIERS (non-last name parts, unquoted, casefolded) is one of these is refused
_DENIED_QUALIFIERS = frozenset(
    {"dbms_xmlgen", "dbms_xmlquery", "dbms_sql", "dbms_ldap", "dbms_xslprocessor", "dbms_pipe"}
    | {"urifactory"}
)
# the only FROMs that may take an ``@name`` bind parameter (they are not FROM items)
_FROM_TAKING_CALLS = frozenset({"EXTRACT", "TRIM", "SUBSTRING", "OVERLAY"})
# standard SQL/JSON functions that match a family (``*_query``) but read nothing outside the row
_SQL_JSON_FUNCTIONS = frozenset({"json_query", "json_value", "json_exists"})
_TABLE_FUNCTIONS = frozenset(
    {
        "glob",
        "external_query",
        # ClickHouse table functions reaching files, URLs, object stores or other servers
        "file",
        "url",
        "s3",
        "s3cluster",
        "gcs",
        "hdfs",
        "azureblobstorage",
        "azureblobstoragecluster",
        "remote",
        "remotesecure",
        "cluster",
        "clusterallreplicas",
        "postgresql",
        "mysql",
        "jdbc",
        "odbc",
        "executable",
        "input",
        "merge",
        "dictionary",
        "mongodb",
        "redis",
        "sqlite",
        "cosn",
        "oss",
        # reach the environment, secrets or settings of the server process
        "getenv",
        "duckdb_secrets",
        "which_secret",
        "current_setting",
    }
)
_LITERAL_GLUE = re.compile(r"(?:\s|\|\|)*")


def _reads_by_text(name: str) -> bool:
    if name in _SQL_JSON_FUNCTIONS:
        return False
    return (
        name in _TEXT_SQL_FUNCTIONS
        or name in _TABLE_FUNCTIONS
        or name.startswith(_TEXT_SQL_PREFIXES)
        or name.endswith(_TEXT_SQL_SUFFIXES)
        or (name.startswith("build_") and name.endswith("_file_url"))  # Snowflake stage URLs
    )


def _changes_state(name: str) -> bool:
    return (
        name in _STATE_FUNCTIONS
        or name.startswith(_STATE_PREFIXES)
        or "replication_slot" in name  # create, drop, copy, advance a slot
    )


def _denied_qualifier(name: str) -> bool:
    return name in _DENIED_QUALIFIERS or name.startswith("utl_") or name.endswith("uritype")


def _fold(name: str) -> str:
    """NFKD, combining marks and format characters (category Cf: soft hyphen, ZWJ, ZWNJ, ZWSP,
    word joiner, BOM) removed, dotless ``\u0131`` read as ``i``, casefolded: ``LOAD_F\u0130LE``,
    ``LOAD_F\u0131LE``, ``LOAD_FI\u00adLE`` and fullwidth letters compare equal to
    ``load_file``. Limit: other-script look-alikes (Cyrillic ``\u0456``, Greek ``\u03bf``) are
    not folded."""
    return (
        "".join(
            c
            for c in unicodedata.normalize("NFKD", name)
            if not unicodedata.combining(c) and unicodedata.category(c) != "Cf"
        )
        .replace("\u0131", "i")
        .casefold()
    )


def _is_name_char(t: Tok) -> bool:
    """A non-ASCII letter, digit, combining mark or format character (Cf) the ASCII tokenizer
    left as punctuation; an invisible character never splits a name."""
    c = t.text
    if t.kind != "punct" or len(c) != 1 or ord(c) <= 127:
        return False
    cat = unicodedata.category(c)
    return cat[0] in "LMN" or cat == "Cf"


def _merge_names(toks: list[Tok]) -> list[Tok]:
    """Keep non-ASCII letters inside one name (``gr``, ``\u00f6``, ``\u00dfe`` are one name).
    The ASCII tokenizer never emits an identifier touching another identifier or a number, so
    such a pair only arises around a non-ASCII character. Parts are joined once (linear)."""
    out: list[Tok] = []
    parts: list[list[str]] = []  # the texts making up each output token
    for t in toks:
        name_char = _is_name_char(t)
        if (
            out
            and out[-1].kind == "ident"
            and out[-1].end == t.start
            and (name_char or t.kind in ("ident", "num"))
        ):
            out[-1] = Tok("ident", "", out[-1].start, t.end)
            parts[-1].append(t.text)
        else:
            out.append(Tok("ident", t.text, t.start, t.end) if name_char else t)
            parts.append([t.text])
    return [Tok(t.kind, "".join(p), t.start, t.end) for t, p in zip(out, parts, strict=True)]


def _bracketed(toks: list[Tok], i: int) -> bool:
    """``[name]``: T-SQL bracket quoting (brackets are punctuation in the blanked view)."""
    return 0 < i < len(toks) - 1 and toks[i - 1].text == "[" and toks[i + 1].text == "]"


def _qualifiers(toks: list[Tok], start: int) -> list[str]:
    """Name parts before the name starting at token ``start`` (``a.b.``, ``"a".[b].``),
    unquoted and casefolded."""
    out: list[str] = []
    k = start
    while k >= 2 and toks[k - 1].text == ".":
        p = k - 2
        if toks[p].text == "]" and p >= 2 and _bracketed(toks, p - 1):
            p -= 2
            out += _fold(toks[p + 1].text).split(".")
        elif toks[p].kind in ("ident", "qident"):
            out += _fold(toks[p].text.strip('"`')).split(".")
        else:
            break
        k = p
    return out


def _joined_literals(sql: str, kinds: str) -> list[str]:
    """String-literal contents, adjacent literals (only whitespace, comments, delimiters or ``||``
    between them) joined into one text."""
    out: list[str] = []
    prev_end = 0
    for m in _STRING_RUN.finditer(kinds):
        gap = "".join(
            c if k == "c" else " "
            for c, k in zip(sql[prev_end : m.start()], kinds[prev_end : m.start()], strict=True)
        )
        if out and _LITERAL_GLUE.fullmatch(gap):
            out[-1] += sql[m.start() : m.end()]
        else:
            out.append(sql[m.start() : m.end()])
        prev_end = m.end()
    return out


_PATH_SUFFIXES = (
    *(".csv", ".tsv", ".parquet", ".json", ".ndjson", ".jsonl", ".xlsx", ".avro", ".orc"),
    *(".gz", ".gzip", ".bz2", ".zst"),
)
_LITERAL_PREFIXES = frozenset({"E", "N", "B", "X", "U"})


def _item_is_file(toks: list[Tok], j: int, param_ok: bool = False) -> str | None:
    """Why the FROM item starting at token ``j`` is a file or URL (DuckDB replacement scan,
    file-as-table, Snowflake stage), else None. Looks through ``(`` and a literal prefix
    (``E'..'``, ``U&'..'``). ``param_ok``: the FROM is not a FROM clause (``IS DISTINCT FROM``,
    ``EXTRACT(x FROM``), so ``@name`` there is a bind parameter."""
    n = len(toks)
    while j < n and toks[j].text == "(":
        j += 1
    if j >= n:
        return None
    if toks[j].text == "@" and not param_ok:
        return "SG801: a stage (@...) as a table is not allowed"
    literal = "SG801: a string literal as a table (file or URL) is not allowed"
    if toks[j].kind == "ident" and toks[j].text.upper() in _LITERAL_PREFIXES:
        k = j + 1
        if toks[j].text.upper() == "U" and k < n and toks[k].text == "&":
            k += 1
        if k < n and toks[k].kind == "str":
            return literal
    if toks[j].kind == "str":
        return literal
    while j < n:  # every part of a qualified name: ``s."x.csv"``, ``c.s."x.csv"``
        if toks[j].kind == "qident":
            name = toks[j].text[1:-1].casefold()
            if "/" in name or "\\" in name or name.endswith(_PATH_SUFFIXES):
                return "SG801: a path-like quoted identifier as a table (file) is not allowed"
        if toks[j].kind not in ("ident", "qident") or j + 1 >= n or toks[j + 1].text != ".":
            break
        j += 2
    return None


def _declares(toks: list[Tok], i: int) -> bool:
    """``WITH name(cols) AS`` / ``t AS name(cols)``: a name right after WITH, WITH RECURSIVE or AS
    that is followed by ``(`` is declared, not called."""
    j = i - 1
    if j >= 0 and toks[j].text.upper() == "RECURSIVE":
        j -= 1
        return j >= 0 and toks[j].text.upper() == "WITH"
    return j >= 0 and toks[j].text.upper() in ("WITH", "AS")


def _is_distinct_from(toks: list[Tok], i: int) -> bool:
    """``IS [NOT] DISTINCT FROM`` ending at the FROM token ``i`` (a comparison, not a clause)."""
    words = [t.text.upper() for t in toks[max(i - 3, 0) : i]]
    return words[-2:] == ["IS", "DISTINCT"] or words[-3:] == ["IS", "NOT", "DISTINCT"]


_FROM_ENDERS = frozenset(
    {"WHERE", "GROUP", "ORDER", "HAVING", "LIMIT", "UNION", "INTERSECT", "EXCEPT", "WINDOW"}
    | {"QUALIFY", "OFFSET", "FETCH", "SELECT", "WITH", "RETURNING", "VALUES"}
)


def _comma_items(toks: list[Tok]) -> tuple[set[int], set[int], set[int]]:
    """One pass over the tokens, tracking the clause at each parenthesis depth. Returns the
    indices of (first tokens of FROM items - after FROM/JOIN [LATERAL/ONLY] or a FROM-list comma,
    names that are CTE declarations after a comma in a WITH clause: ``, name(cols) AS (``,
    the FROM items of those that follow ``DISTINCT FROM`` or a FROM directly inside
    ``EXTRACT(``/``TRIM(``/``SUBSTRING(``/``OVERLAY(``)."""
    files: set[int] = set()
    decls: set[int] = set()
    params: set[int] = set()
    callers: list[str] = []  # the token before each open parenthesis
    stack: list[list[bool]] = [[False, False]]  # [in FROM list, in WITH clause]
    match: dict[int, int] = {}
    opens: list[int] = []
    for i, t in enumerate(toks):
        if t.text == "(":
            opens.append(i)
        elif t.text == ")" and opens:
            match[opens.pop()] = i
    for i, t in enumerate(toks):
        st = stack[-1]
        up = t.text.upper() if t.kind == "ident" else ""
        if t.text == "(":
            prev = toks[i - 1].text.upper() if i else ""
            stack.append([st[0] and prev in ("FROM", "JOIN", ",", "("), False])  # (a, 'f') list
            callers.append(prev)
        elif t.text == ")":
            if len(stack) > 1:
                stack.pop()
            if callers:
                callers.pop()
        elif up in ("FROM", "JOIN"):
            j = i + 1
            while j < len(toks) and toks[j].text.upper() in ("LATERAL", "ONLY"):
                j += 1
            files.add(j)
            if up == "FROM" and (
                _is_distinct_from(toks, i) or (callers and callers[-1] in _FROM_TAKING_CALLS)
            ):
                params.add(j)  # not a FROM clause: never opens a FROM list
            else:
                st[0] = True
        elif up == "WITH":
            st[0], st[1] = False, True
        elif up in _FROM_ENDERS:
            st[0] = False
            if up == "SELECT":
                st[1] = False
        elif t.text == ",":
            j = i + 1
            while j < len(toks) and toks[j].text.upper() in ("LATERAL", "ONLY"):
                j += 1
            if st[0]:
                files.add(j)
            p = j + 3 if _bracketed(toks, j + 1) else j + 1  # ``, [name](cols) AS (``
            if st[1] and p < len(toks) and toks[p].text == "(" and p in match:
                k = match[p] + 1
                if k + 1 < len(toks) and toks[k].text.upper() == "AS" and toks[k + 1].text == "(":
                    decls.add(j)
    return files, decls, params


@dataclass(frozen=True)
class GuardVerdict:
    ok: bool
    reasons: tuple[str, ...] = ()


def check_sql(
    sql: str, dialect: str | None = None, *, never_query: Collection[ObjectRef] = ()
) -> GuardVerdict:
    """Verdict on one statement of agent SQL (see the module docstring for the limits)."""
    if not isinstance(sql, str) or not sql.strip():
        return GuardVerdict(False, ("SG801: empty SQL",))
    if len(sql) > MAX_SQL_CHARS:
        return GuardVerdict(False, (f"SG801: longer than {MAX_SQL_CHARS} characters",))
    lexed, agreed = agreed_lex(sql)
    if not agreed:
        return GuardVerdict(False, ("SG801: ambiguous across SQL dialects",))
    reasons: list[str] = []

    def add(r: str) -> None:
        if r not in reasons:
            reasons.append(r)

    if lexed.bang:
        add("SG801: '/*!' and '/*M!' executable comments are not allowed")
    if not lexed.terminated:
        add("SG801: unterminated quote or comment")
    if any(c == "\\" and k == "i" for c, k in zip(sql, lexed.kinds, strict=True)):
        add("SG801: a backslash inside a quoted identifier is not allowed")
    code = blank(sql, keep_idents=False, lexed=lexed).view
    if _UNICODE_ESCAPE.search(code):
        add("SG801: U& escapes are not allowed")
    text = code.strip()
    if text.endswith(";"):
        text = text[:-1].rstrip()
    if ";" in text:
        add("SG801: more than one statement")
    bad = _FORBIDDEN.search(text)
    if bad:
        add(f"SG801: not read-only; found {bad.group(0).upper()}")
    first = text.lstrip("( \t\r\n").split(None, 1)[0].upper() if text.strip("( \t\r\n") else ""
    if first not in _ALLOWED_FIRST:
        add(f"SG801: must start with SELECT or WITH, got {first or 'nothing'!r}")

    banned = {_fold(b.table): b.table_ref() for b in never_query}
    toks = _merge_names(tokenize(blank(sql, lexed=lexed).view))
    comma_files, comma_decls, comma_params = _comma_items(toks)
    for j in sorted(comma_files):
        why = _item_is_file(toks, j, j in comma_params)
        if why:
            add(why)
    for i, t in enumerate(toks):
        if t.kind not in ("ident", "qident"):
            continue
        text_ = t.text.strip('"`')
        folded = _fold(text_)
        names = {folded} | set(folded.split("."))
        for key, ref in banned.items():
            if key in names:
                add(f"SG802: reads never-query table {ref.canonical()}")
        start, after = (i - 1, i + 2) if _bracketed(toks, i) else (i, i + 1)  # T-SQL ``[f](``
        if after + 1 < len(toks) and toks[after].text == "@":
            # Oracle remote call ``f@link(``, ``f@"LNK"(``, ``f@link.example.com(``,
            # ``f@lnk@inst(``: ``@`` or ``.`` then a bare or quoted name, repeated
            while (
                after + 1 < len(toks)
                and toks[after].text in ("@", ".")
                and toks[after + 1].kind in ("ident", "qident")
            ):
                after += 2
        call = (
            after < len(toks)
            and toks[after].text == "("
            and not _declares(toks, start)
            and start not in comma_decls
        )
        *own, last = folded.split(".")  # backtick `a.b.f` names a qualified function
        if call and _reads_by_text(last):
            add(f"SG801: {last}() runs SQL or reads a table or file named by text")
        if call and _changes_state(last):
            add(f"SG801: {last}() changes server state")
        if call:
            for q in _qualifiers(toks, start) + own:
                if _denied_qualifier(q):
                    add(f"SG801: {q}.{last}() runs SQL by text, reads files or reaches the network")
        followed = i + 1 < len(toks) and toks[i + 1].text == "("
        if followed and folded in ("identifier", "table"):
            plain = (
                i + 3 < len(toks)
                and toks[i + 2].kind in ("ident", "qident")
                and toks[i + 3].text == ")"
            )
            if folded == "identifier" and not plain:
                add("SG801: IDENTIFIER() with a non-identifier argument cannot be checked")
            if folded == "table" and i + 2 < len(toks) and toks[i + 2].kind == "str":
                add("SG802: a string given to TABLE( cannot be checked")
    if banned:
        for lit in _joined_literals(sql, lexed.kinds):
            lit = _fold(lit)
            for key, ref in banned.items():
                if key in lit:
                    add(f"SG802: a string literal names never-query table {ref.canonical()}")
    return GuardVerdict(not reasons, tuple(reasons))
