"""Source code domain contract (tool prefix ``code_``, env prefix ``SOURCE_CODE``).

Vendor-neutral specification of what the source code specialist can read from the organisation's code hosting
platform, for security code review and code questions: pull requests (merge requests) with their patches and reviews,
comparisons between refs, commits and history, files and directory trees, code search across the organisation, and
repository facts. Read-only: no write tools and no automatic actions (commenting on, approving, merging or closing a
pull request is recommended to a person). An adapter for a real product implements this contract (see
``example.py``) and must pass ``tests/test_contracts.py`` and ``tests/test_contract_source_code.py``.

Who may use it: the server offers the source code specialist only to Jarvis's authorized writers
(``JARVIS_WRITERS``, the security engineers) and the alert pipeline's trigger bots (``JARVIS_TRIGGER_BOTS``, whose
threat-intel posts start exposure hunts that look for vulnerable dependency versions in code). Everyone else is
refused before the specialist runs, from the guard-signed requester.

Configuration (org.env / tools.env)
-----------------------------------
``SOURCE_CODE_PROVIDER`` (adapter key), ``SOURCE_CODE_BASE_URL`` (bare https origin of the platform's API),
``SOURCE_CODE_CONSOLE_URL`` (the web origin people open: links in results, and links the model is given),
``SOURCE_CODE_ORG`` (the ONE organisation / owner / group every request is fixed to; never taken from model input).
Credentials: an app identity that mints short-lived tokens, as ``SOURCE_CODE_CLIENT_ID`` (the app id) +
``SOURCE_CODE_PRIVATE_KEY_B64`` (its signing key), with the installation (if the product has one) in an extra
non-secret setting the adapter documents (for example ``SOURCE_CODE_INSTALLATION_ID``); or a read-only
``SOURCE_CODE_API_TOKEN``.

Credential scope: read access to code, metadata and pull requests in the one organisation, nothing else. Prefer an
app over a personal token: its tokens can be narrowed per call (below) and expire within the hour.

Common envelope
---------------
Every tool returns a JSON object with ``status``: ``ok``, ``not_found`` (repo, ref, file, PR or commit), ``refused``
(another organisation, a link on another host), ``invalid_input`` (nothing sent; fix the input named in
``message``), ``rate_limited`` (wait; ``retry_after``), ``error`` (``message``; a failure is NOT evidence about the
code), ``not_implemented`` (the example skeleton). ``repo`` is always ``<SOURCE_CODE_ORG>/<name>``. Every file or
line the model may link to comes with ``url`` (the file at an exact commit SHA) and ``line_anchor`` (a format string
such as ``#L{line}``), so links are built only from what was read. Results cut to fit carry ``truncated: true`` and
say what was cut (``patches_omitted``, ``patch_truncated``, ``files_note``).

``code_get_pull_request(repo, number?, path_filter?, include_patches?, max_patch_chars?)``
    ``number``, ``title``, ``body`` (redacted), ``author``, ``state`` (open, merged, closed, draft), ``base {ref,
    sha}``, ``head {ref, sha}``, ``labels``, ``reviews [{author, state, submitted_at}]``, ``files [{path, status,
    additions, deletions, patch?, patch_truncated?, url, line_anchor}]``, ``patches_omitted [paths]``. A PR link in
    ``repo`` fills ``number``.

``code_list_pull_requests(repo, state?, limit?)``
    ``pull_requests [{number, title, author, state, base, head, created_at, updated_at, merged_at, labels}]``, most
    recently updated first.

``code_compare(repo, base, head, path_filter?, include_patches?, max_patch_chars?)``
    ``base...head``: ``ahead_by``, ``behind_by``, ``commits [{sha, author, date, message_first_line}]``, ``files``
    as above.

``code_get_commit(repo, ref?, path_filter?, include_patches?, max_patch_chars?)``
    ``sha``, ``author``, ``committer``, ``signature_verified``, ``message`` (redacted), ``parents``, ``files``. A
    commit link in ``repo`` fills ``ref``.

``code_list_commits(repo, ref?, path?, author?, since_days?, limit?)``
    ``commits [{sha, date, author, message_first_line, url}]``.

``code_get_file(repo, path?, ref?, start_line?, end_line?)``
    A file: ``path``, ``ref``, ``sha`` (the commit read), ``size``, ``total_lines``, ``start_line``, ``end_line``,
    ``content`` (``N: line`` per line, redacted, up to ``MAX_FILE_CHARS``), ``next_start_line`` when there is more,
    ``url``, ``line_anchor``. A directory: ``type: dir`` and ``entries [{name, type, size}]``. A file link in
    ``repo`` fills ``path`` and ``ref``.

``code_list_files(repo, ref?, path_prefix?, contains?, limit?)``
    ``paths``, ``directories {prefix: count}``, ``total``, ``truncated``.

``code_search(query, repo?, limit?)``
    Code search across every repository of the organisation (or one): ``total``, ``items [{repo, path, url,
    fragments [redacted text]}]``. Default branches only. The adapter appends its search syntax primer to the
    description with ``with_primer``. Owner / organisation qualifiers in ``query`` are removed: the organisation is
    always ``SOURCE_CODE_ORG``.

``code_get_repo(repo)``
    ``default_branch``, ``visibility``, ``archived``, ``language``, ``topics``, ``pushed_at``.

Guardrails an implementation MUST enforce
-----------------------------------------
* Every request names ``SOURCE_CODE_ORG`` as the owner (a constant from configuration, never model input) and matches
  an exact route allowlist (method, path shape, query keys, which credential) checked before any network I/O. Paths
  are built only from validated names (``NAME_SHAPE``), refs (``REF_SHAPE``, no ``..``, no leading ``-`` or ``/``)
  and paths (no ``..`` segments, no control characters). A link is accepted only on ``SOURCE_CODE_CONSOLE_URL`` and
  only for ``SOURCE_CODE_ORG``. No redirects; proxy env ignored.
* Tokens are narrowed twice: to read permissions on code, metadata and pull requests only (and only those the app
  actually holds; a write permission added to the app later is never requested, and a token minted with anything
  broader than read is discarded unused), and to the ONE repository the call names (only an organisation-wide code
  search gets a token without a repository list). Every token mint writes an audit line (repository, permissions,
  expiry).
* File contents, patches, PR bodies, commit messages and search fragments pass through secret redaction before the
  model sees them: private key blocks, cloud and SaaS access keys, chat and code-host tokens, JWTs, credentials in
  URLs and quoted values assigned to secret-looking names become ``[redacted:<kind>]``, keeping line numbers. The
  app key, signed assertions and every token are scrubbed from all output and never logged.
* Patches share a budget (``PATCH_BUDGET_CHARS``; per file ``DEFAULT_PATCH_CHARS``, max ``MAX_PATCH_CHARS``);
  lockfiles and generated files are listed without a patch unless ``path_filter`` names them. Results are capped
  (``MAX_RESULT_CHARS``) by shortening the longest patch, then the file content, then dropping list rows.
* Each tool call has a request budget (``MAX_REQUESTS_PER_CALL``, token mints included) and a time budget
  (``CALL_BUDGET_S``); a short rate limit is retried once; code search is paced to the platform's search limit.
"""

from __future__ import annotations

import copy
import re
from typing import Any

PREFIX = "SOURCE_CODE"
TOOL_PREFIX = "code_"

PR_STATES = ("open", "closed", "all")
DEFAULT_PRS, MAX_PRS = 20, 50
DEFAULT_COMMITS, MAX_COMMITS = 20, 100
DEFAULT_FILES, MAX_FILES = 300, 800
DEFAULT_SEARCH, MAX_SEARCH = 20, 50
MAX_SINCE_DAYS = 3650
MAX_FILE_CHARS = 30_000
DEFAULT_PATCH_CHARS, MAX_PATCH_CHARS = 6_000, 20_000
PATCH_BUDGET_CHARS = 26_000
MAX_RESULT_CHARS = 38_000
MAX_QUERY_CHARS = 256
MAX_PATH_CHARS = 1_000
MAX_REQUESTS_PER_CALL = 10
CALL_BUDGET_S = 225
#: Permissions a minted token may ask for, each at read only.
READ_PERMISSIONS = ("contents", "metadata", "pull_requests")

#: A repository (or organisation) name. A name made only of dots (``.``, ``..``) is never valid.
NAME_SHAPE = re.compile(r"[A-Za-z0-9._-]{1,100}", re.ASCII)
#: A branch, tag or SHA. Checked with BAD_REF too.
REF_SHAPE = re.compile(r"[A-Za-z0-9._/@+-]{1,200}", re.ASCII)
BAD_REF = re.compile(r"\.\.|//|^/|/$|^-|\.lock(?:/|$)|@\{|\.$|/\.", re.ASCII)
SHA_SHAPE = re.compile(r"[0-9a-fA-F]{7,40}", re.ASCII)

PRIMER_SLOT = "<code-search primer>"

_REPO = {"type": "string", "description": "Repository: its name, `<org>/<name>`, or a link to it on the code host "
                                          "(a pull request, commit or file link fills the other inputs)."}
_PATCH_INPUTS = {
    "path_filter": {"type": "string", "description": "Only files whose path contains one of these comma-separated "
                                                     "substrings (case-insensitive). Use it to read patches the first "
                                                     "call omitted or skipped."},
    "include_patches": {"type": "boolean", "description": "Default true. False lists files only."},
    "max_patch_chars": {"type": "integer", "description": f"Per-file patch cap, default {DEFAULT_PATCH_CHARS}, max "
                                                          f"{MAX_PATCH_CHARS}. All patches share {PATCH_BUDGET_CHARS}."},
}

TOOLS: list[dict] = [
    {
        "name": "code_get_pull_request",
        "description": (
            "One pull request (merge request): title, description, author, state (open, merged, draft), base and "
            "head branch and SHA, labels, reviews (who approved or requested changes), and the changed files with "
            "their unified-diff patches (secrets redacted, budgeted; lockfiles and generated files listed without a "
            "patch). Start every review here. Patches show only a few lines of context: read the surrounding code "
            "with code_get_file at the head SHA. When patches are omitted, call again with path_filter. Read-only."),
        "input_schema": {"type": "object", "properties": {
            "repo": _REPO, "number": {"type": "integer", "description": "Pull request number (optional with a link)."},
            **_PATCH_INPUTS}, "required": ["repo"]},
    },
    {
        "name": "code_list_pull_requests",
        "description": ("Recent pull requests in a repository (most recently updated first): number, title, author, "
                        "state, branches, dates, labels. Use it to find a pull request or pick recent ones to "
                        "review. Read-only."),
        "input_schema": {"type": "object", "properties": {
            "repo": _REPO, "state": {"type": "string", "enum": list(PR_STATES), "description": "Default open."},
            "limit": {"type": "integer", "description": f"Default {DEFAULT_PRS}, max {MAX_PRS}."}},
            "required": ["repo"]},
    },
    {
        "name": "code_compare",
        "description": ("Diff between two refs (branch, tag or SHA): base...head. Commits on head not on base, and "
                        "changed files with redacted, budgeted patches. Use it for a branch without a pull request, a "
                        "release range, or what changed between two versions. Read-only."),
        "input_schema": {"type": "object", "properties": {
            "repo": _REPO, "base": {"type": "string", "description": "Base ref (branch, tag or SHA)."},
            "head": {"type": "string", "description": "Head ref (branch, tag or SHA)."}, **_PATCH_INPUTS},
            "required": ["repo", "base", "head"]},
    },
    {
        "name": "code_get_commit",
        "description": ("One commit: author, committer, whether its signature is verified, message, parents, and the "
                        "changed files with redacted, budgeted patches. Read-only."),
        "input_schema": {"type": "object", "properties": {
            "repo": _REPO, "ref": {"type": "string", "description": "Commit SHA (or a branch or tag for its tip). "
                                                                    "Optional with a commit link."},
            **_PATCH_INPUTS}, "required": ["repo"]},
    },
    {
        "name": "code_list_commits",
        "description": ("Commit history of a branch, optionally for one file or directory, by author, or since N "
                        "days ago: SHA, date, author, first line of the message. Use it for who changed a file and "
                        "when. Read-only."),
        "input_schema": {"type": "object", "properties": {
            "repo": _REPO, "ref": {"type": "string", "description": "Branch, tag or SHA. Default: default branch."},
            "path": {"type": "string", "description": "Only commits touching this file or directory."},
            "author": {"type": "string", "description": "The author's code-host login or email."},
            "since_days": {"type": "integer", "description": f"Only the last N days (max {MAX_SINCE_DAYS})."},
            "limit": {"type": "integer", "description": f"Default {DEFAULT_COMMITS}, max {MAX_COMMITS}."}},
            "required": ["repo"]},
    },
    {
        "name": "code_get_file",
        "description": (
            f"A file's content with line numbers (up to {MAX_FILE_CHARS} characters per call; use start_line and "
            "end_line for big files, and next_start_line to continue), at a branch, tag or SHA (default branch if "
            "none). A directory path lists its entries. Secrets in the file arrive as [redacted:<kind>]. Use it to "
            "read the code around a diff: the caller, the controller's filters, the model's scopes, the config a "
            "change relies on. Read-only."),
        "input_schema": {"type": "object", "properties": {
            "repo": _REPO, "path": {"type": "string", "description": "Path in the repo (optional with a file link)."},
            "ref": {"type": "string", "description": "Branch, tag or SHA. For a pull request, use the head SHA."},
            "start_line": {"type": "integer", "description": "First line to return (1-based)."},
            "end_line": {"type": "integer", "description": "Last line to return."}}, "required": ["repo"]},
    },
    {
        "name": "code_list_files",
        "description": ("File paths in a repository at a ref (default branch if none), optionally under a directory "
                        "(path_prefix) or containing a substring (contains), plus subdirectory counts. Use it to find "
                        "where things live (routes, controllers, CI workflows, Dockerfiles, manifests). Read-only."),
        "input_schema": {"type": "object", "properties": {
            "repo": _REPO, "ref": {"type": "string", "description": "Branch, tag or SHA."},
            "path_prefix": {"type": "string", "description": "Only paths under this directory."},
            "contains": {"type": "string", "description": "Case-insensitive substring of the path."},
            "limit": {"type": "integer", "description": f"Default {DEFAULT_FILES}, max {MAX_FILES}."}},
            "required": ["repo"]},
    },
    {
        "name": "code_search",
        "description": (
            "Search code across every repository of the organisation, or one with `repo`: where a function, class, "
            "setting or library is used, which repositories pin a package version, where a secret name or endpoint "
            "appears. Default branches only. The code host limits searches per minute: make each count. Read-only. "
            "Search syntax: " + PRIMER_SLOT),
        "input_schema": {"type": "object", "properties": {
            "query": {"type": "string", "description": f"The search, max {MAX_QUERY_CHARS} characters."},
            "repo": {**_REPO, "description": "Limit to one repository (optional)."},
            "limit": {"type": "integer", "description": f"Default {DEFAULT_SEARCH}, max {MAX_SEARCH}."}},
            "required": ["query"]},
    },
    {
        "name": "code_get_repo",
        "description": "Repository facts: default branch, visibility, archived, language, topics, last push. "
                       "Read-only.",
        "input_schema": {"type": "object", "properties": {"repo": _REPO}, "required": ["repo"]},
    },
]

WRITE_TOOLS: list[dict] = []
LIST_TOOLS: list[dict] = []

TOOL_NAMES = frozenset(t["name"] for t in TOOLS)
ALL_TOOL_NAMES = TOOL_NAMES


def tool(name: str) -> dict[str, Any] | None:
    """The schema for one tool of this domain, or None."""
    return next((copy.deepcopy(t) for t in TOOLS if t["name"] == name), None)


def with_primer(tools: list[dict], name: str, primer: str) -> list[dict]:
    """A copy of ``tools`` with the adapter's search-syntax primer put into tool ``name``'s description (replacing
    ``PRIMER_SLOT``, or appended when the description has none). Raises KeyError for an unknown tool name."""
    out = copy.deepcopy(tools)
    t = next((x for x in out if x.get("name") == name), None)
    if t is None:
        raise KeyError(f"no tool named {name!r}")
    text = str(primer or "").strip()
    desc = t.get("description", "")
    t["description"] = desc.replace(PRIMER_SLOT, text) if PRIMER_SLOT in desc else f"{desc} {text}".strip()
    return out
