# Sanitizer-aware CodeQL queries

This query pack uses CodeQL CLI **2.27.4**, `codeql/python-queries` **1.9.0** and
`codeql/python-all` **7.2.9**. Its suite resolves to the default 45 Python queries:
42 unchanged queries plus three replacement queries importing `Sanitizers.qll`.
The replacements retain the upstream query bodies and metadata, including stable
rule IDs, and add the sanitizer import. Sources and sinks are unchanged.
The upstream source is [github/codeql at codeql-cli/v2.27.4](https://github.com/github/codeql/tree/codeql-cli/v2.27.4/python/ql/src/Security),
available under the [MIT license](https://github.com/github/codeql/blob/codeql-cli/v2.27.4/LICENSE).

The stock queries have no data-extension barrier hook at these versions. Adding a
model pack alongside the stock queries therefore does not change their results.
The suite replaces only clear-text logging, clear-text storage and sensitive-data
hashing. Actions and Ruby retain their default suites.

Local helper calls are bound through their import alias variable, not external API
graphs. Reassigned helper names are excluded from the model.

A second `scrub` argument alone is **not** a barrier: empty, unrelated and arbitrary
collections remain visible to the queries. The logging boundaries are the reviewed
`UniFiClient._audit_write` call with a uniquely assigned `configured_secrets(self._settings)`
collection, and `_audit_mutation` with `configured_secrets(extra=request_path_secrets(method, path))`.
The audit `_safe_reason` result is recognized only at its reviewed call in
`AuditStream._record`, whose unique collection assignment calls the accessor returning
configured secrets. Generic `_safe_reason` calls and its internal parameter-based scrub
are not barriers. Reassignment of a collection invalidates the model.
`mask_error_text` and relay `mask_path` are recognized only after those boundaries.
The native proof plants empty/unrelated collections both directly and through
`_safe_reason` **inside audit.py**, as well as retaining the five external controls.
The fingerprint barrier is confined to the data input
of `hmac.digest(_KEY, ...)` in `fingerprint.key_digest_bytes`, with a module key
initialized by `secrets.token_bytes(32)`. Bare hashes and constant-key MACs elsewhere
are outside the model.

## Enabling the public workflow

After the workflow is reviewed and published, the repository owner selects
**Settings > Code security > CodeQL > Default > Advanced**. GitHub refuses uploads
from an advanced workflow while default setup remains enabled. Publishing this
file alone does not make that settings change. The workflow runs only in public
repositories; the private scan must explicitly load `python.yml` for parity.

`python.yml` selects the complete replacement suite rather than adding the pack to
the stock suite: running both would retain the four original false positives.
The suite selects replacements by excluding exactly the three upstream query paths.
Their stable rule IDs preserve tracking for findings outside the reviewed sites.

The advanced workflow also scans weekly (`23 5 * * 1`, Monday at 05:23 UTC).
The public export pins its job to `ubuntu-latest`; repository runner variables
cannot redirect public pull requests to a self-hosted runner.
