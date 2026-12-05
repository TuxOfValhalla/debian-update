# Conformance fixtures

Shared contract between Norse RustGuard and other programs that write or read the same flight-recorder format.
Every implementation must read and interpret these files the same way. All data is synthetic; `/home/exampleuser`,
`exampleuser` and `examplehost` are stand-ins.

## Files

* `records.jsonl`: 23 flight-recorder lines (one JSON object per line). Covers all six levels (INFO, WARN, HOLD, RESCUE,
  VETO, ERROR), every contract category, unknown categories (upper and lower case), an unknown level, level aliases and
  long key names, trimmed and case-insensitive matching, unknown extra fields, the fields `feat`, `v` and `pid` (lines 8
  and 14), missing optional fields, Unicode, a long message, a bad timestamp, a missing required field, and lines that
  contain home paths, a user name and a host name (lines 17-18), also between hyphens and other separators (lines 22-23).
* `expected.json`: for each line (key = 1-based line number) the expected reading: `valid`, `cat`, `lvl`, whether `feat`,
  `v`, `app` and `pid` are present, and `redact_required` / `redact` (expected text of the redacted fields; `d.<key>` means a
  string inside the `d` object). The `redaction_context` object gives the home, user and host values, the rules and the
  `word_rule` (what counts as a whole word).
* `verdicts.json`: verdict semantics as data: the four verdicts (Pass, Note, Hold, Veto) with logged level and scope
  behaviour, the rules R1-R6, `cases` (input verdict from a guard or non-guard, expected result) and `scope_cases`
  (which scopes are held; aggregation; S6-S13: instance scopes `group:id` such as `kernel:<release>`, which a group
  scope matches, and which instance names a reader accepts).

## How another implementation uses them

1. Read each line of `records.jsonl` with your reader. Compare the parsed category and level with `expected.json`
   (a line with `valid: false` must be skipped, not turned into a record). Unknown fields must be ignored, a category
   outside the contract list is read as SYSTEM, an unknown level as WARN.
2. For lines with `redact_required: true`, run your writer-side redaction with the given context and compare the named
   fields with `redact`. No other text may change.
3. Run each entry of `cases` and `scope_cases` in `verdicts.json` through your verdict logic. Guard status is given by the
   case (`hook` is a guard when its name starts with `Guard`, see `guards_example`).
4. The fixture is only data. The Rust test `crates/norse-rustguard/tests/conformance.rs` checks that the files are well
   formed and consistent with each other, and runs the RustGuard reader, redactor and verdict logic against them.

A format change happens here first, with a new `v`.

## Rules

* **Categories are open.** A writer may use any category (for example `CAPTURE`), and a reader may show it as written.
  The contract categories are `SYSTEM`, `APP`, `FEATURE`, `PANIC`, `MEMORY`, `CPU`, `THREAD`, `ENV`, `LIB` and `CONFIG`;
  for conformance, every other category is reported as `SYSTEM`. Matching is trimmed and case-insensitive. There are
  no category aliases: a program with its own domain names maps them on its own side, or keeps them as open categories.
* **Levels** are matched trimmed and case-insensitive with these aliases: `WARNING` = WARN, `HELD` = HOLD, `HEALED` =
  RESCUE, `BLOCKED` = VETO, `ERR`, `FAIL`, `FAILED` = ERROR. An unknown level is read as WARN (shown, never hidden).
* **Key names**: the long names `timestamp`, `category`, `level`, `message` and `data` are accepted for `ts`, `cat`, `lvl`,
  `msg` and `d`.
* **Timestamps**: RFC 3339 (`2026-11-01T12:00:01Z`, with or without fractions of a second; writers use UTC with
  milliseconds); `YYYY-MM-DD HH:MM:SS` is accepted and read as UTC. A line with any other timestamp is skipped.
* **Hold level**: a hold is written as HOLD. Readers also accept WARN for a hold (`accepted_logged_levels` in
  `verdicts.json`), because older writers log it that way.
* **Instance scopes** (`group:id`, added by fedora-update, `VENDORED.md` V-4): the group is `a-z 0-9 _ . -` (at most
  64 bytes), the id `A-Z a-z 0-9 _ . + ~ ^ -` (at most 128 bytes). A reader refuses any other name; a writer replaces
  the characters that are not allowed with `_`. A held instance is matched by exact name like any scope (R2); a group
  scope `kernel` matches `kernel`, `kernel.<x>` and `kernel:<id>`.
* **`until`** on a hold is optional; null or missing means "until the check passes".
* **Redaction** is done by the writer, with the rules in `expected.json`. Only those rules are fixed so far.
  The user and host names are replaced as whole words: a word is a run of letters, digits and `_`, and every other
  character ends it (`-`, `.`, `/`, `:`, `=`, a space, ...). So the user name in `-home-<name>-project` or `<name>-photos`
  is replaced, in `<name>s` or `<name>_2` it is not. Names shorter than three characters and the host name `localhost`
  are never replaced. Redaction is pattern matching: it cannot find a name written in another form.
* **`app`** has no fixed default in the contract: a reader may show a missing `app` as it likes.
* **`pid`** (process id of the writer) is an additive field of `v` 1: several processes may share one log, and `pid`
  tells their records apart. Readers that do not know it ignore it.
* **Size**: a record line is at most 4000 bytes; an oversized record is shortened by the writer (data first, then the
  message). Readers must not shorten anything.
