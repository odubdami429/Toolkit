"""Source code: EXAMPLE read adapter (skeleton).

Implements the read interface from ``providers/__init__.py`` against ``contract.TOOLS`` (with this adapter's code
search primer filled in by ``contract.with_primer``). Generic input validation is real (the fixed organisation, repo
names and links, refs, paths, line ranges, caps) so the contract tests exercise it; every vendor call is a stub
returning ``status: not_implemented``. Copy this file to ``<your_product>.py``, write your search primer, replace each
``# TODO: call your vendor API``, register it in ``providers/__init__.py`` and make the contract tests pass.

Settings read here: ``SOURCE_CODE_BASE_URL``, ``SOURCE_CODE_CONSOLE_URL`` (links in and out), ``SOURCE_CODE_ORG``
(the one organisation every request names) and credentials ``SOURCE_CODE_CLIENT_ID`` + ``SOURCE_CODE_PRIVATE_KEY_B64``
(an app that mints tokens) or ``SOURCE_CODE_API_TOKEN``.

Dependencies: ``org`` and the standard library. Target: Python 3.12.
"""

from __future__ import annotations

import logging
import math
import re
from typing import Any, Callable, Mapping
from urllib.parse import unquote, urlsplit

import org
from providers.source_code import contract

log = logging.getLogger(__name__)

#: Replace with a short primer for your code host's search syntax (words, exact phrases, language / path / file name
#: qualifiers, an example that finds a pinned dependency version).
SEARCH_PRIMER = "(document your search syntax here)"

TOOLS = contract.with_primer(contract.TOOLS, "code_search", SEARCH_PRIMER)
TOOL_NAMES = contract.TOOL_NAMES

NOT_IMPLEMENTED_NEXT_STEP = "Say this lookup isn't implemented in this deployment; never invent code or findings."
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
#: Link kinds a code-host URL may carry after /<org>/<repo>/ (pull or merge requests, commits, files, directories).
_LINK_KINDS = {"pull": "pull", "pulls": "pull", "merge_requests": "pull", "commit": "commit", "commits": "commit",
               "blob": "blob", "tree": "tree"}
#: Owner / organisation qualifiers removed from a search query: the organisation is fixed by configuration.
_QUALIFIER = re.compile(r"(?i)(?<!\S)-?(?:org|repo|user|owner|group|project)\s*:\s*\S+")


class ToolError(Exception):
    """Raised by input checks; ``result`` is the dict returned to the model."""

    def __init__(self, message: str, *, status: str = "error", next_step: str = "", **extra: Any):
        super().__init__(message)
        self.result = {"status": status, "message": message, **extra}
        if next_step:
            self.result["next_step"] = next_step


def invalid(message: str) -> ToolError:
    return ToolError(message, status="invalid_input", error_kind="INPUT",
                     next_step="Nothing was sent. Fix the input as described and call the tool again.")


def refused(message: str) -> ToolError:
    return ToolError(message, status="refused",
                     next_step="Only this organisation's repositories can be read; don't try another owner or host.")


def not_implemented(name: str, **echo: Any) -> dict:
    return {"status": "not_implemented", "tool": name,
            "message": f"{name} is not implemented by the example source code adapter.",
            "next_step": NOT_IMPLEMENTED_NEXT_STEP, **({"validated": echo} if echo else {})}


# --- client ----------------------------------------------------------------------------------------------------------

class ExampleClient:
    """Holds the API and web origins, the fixed organisation and the credentials. A real adapter adds its HTTP client,
    its token minting (narrowed to read permissions and one repository) and its exact route allowlist here."""

    def __init__(self, base_url: str, console_url: str, org_name: str, credentials: dict[str, str]):
        self.base_url = base_url
        self.console_url = console_url or base_url
        self.org = org_name
        self.__credentials = dict(credentials)

    def __repr__(self) -> str:
        return f"{type(self).__name__}(base={self.base_url!r}, org={self.org!r}, credentials=<redacted>)"

    __str__ = __repr__

    def _secrets_for_scrub(self) -> list[str]:
        return [v for v in self.__credentials.values() if v]

    # TODO: call your vendor API. Implement ONE `_call(method, path, params, credential_kind)` that refuses anything
    # but an exact route in your allowlist (method, path shape with the fixed org, query keys, which credential) BEFORE
    # any network I/O, never follows redirects, ignores proxy env, counts requests and time against
    # contract.MAX_REQUESTS_PER_CALL / contract.CALL_BUDGET_S, and retries a short rate limit once. Mint tokens for
    # contract.READ_PERMISSIONS at read only, for the one repository named; discard a token that comes back broader;
    # audit every mint. Redact secrets in contents, patches, bodies, messages and search fragments.


def credentials_from_env(env: Mapping[str, str], prefix: str) -> dict[str, str] | None:
    """The configured credential set for a domain prefix, or None. An app id needs its signing key (or a secret)."""
    get = lambda k: str(env.get(f"{prefix}_{k}", "") or "").strip()  # noqa: E731
    if get("CLIENT_ID") and (get("PRIVATE_KEY_B64") or get("CLIENT_SECRET")):
        return {"client_id": get("CLIENT_ID"), "client_secret": get("CLIENT_SECRET"),
                "key_id": get("KEY_ID"), "private_key_b64": get("PRIVATE_KEY_B64")}
    if get("API_TOKEN"):
        return {"api_token": get("API_TOKEN")}
    return None


def client_from_env(env: Mapping[str, str]) -> ExampleClient | None:
    """A client when SOURCE_CODE_BASE_URL, SOURCE_CODE_ORG and credentials are set, else None. Never raises."""
    try:
        base = org.base_url(f"{contract.PREFIX}_BASE_URL", env=env)
        console = org.base_url(f"{contract.PREFIX}_CONSOLE_URL", env=env)
    except ValueError:
        log.warning("%s_BASE_URL / %s_CONSOLE_URL is not a bare https origin", contract.PREFIX, contract.PREFIX)
        return None
    owner = str(env.get(f"{contract.PREFIX}_ORG", "") or "").strip()
    if owner and not contract.NAME_SHAPE.fullmatch(owner):
        log.warning("%s_ORG is not a valid organisation name", contract.PREFIX)
        return None
    creds = credentials_from_env(env, contract.PREFIX)
    return ExampleClient(base, console, owner, creds) if base and owner and creds else None


# --- input checks ----------------------------------------------------------------------------------------------------

def _text(v: Any) -> str:
    return v.strip() if isinstance(v, str) else ""


def integer(args: dict, key: str, default: int | None, lo: int, hi: int) -> int | None:
    v = args.get(key)
    if v is None or v == "":
        return default
    if isinstance(v, bool):
        raise invalid(f"`{key}` must be a whole number.")
    try:
        n = float(v)
    except (TypeError, ValueError):
        raise invalid(f"`{key}` must be a whole number (got {str(v)[:40]!r}).") from None
    if math.isnan(n) or math.isinf(n):
        raise invalid(f"`{key}` must be a finite number.")
    return int(max(lo, min(hi, n)))


def ref(raw: Any, key: str = "ref") -> str:
    s = _text(raw)
    if not s:
        return ""
    if not contract.REF_SHAPE.fullmatch(s) or contract.BAD_REF.search(s):
        raise invalid(f"`{key}` must be a branch, tag or commit SHA.")
    return s


def path(raw: Any, key: str = "path") -> str:
    s = _text(raw).strip("/")
    if not s:
        return ""
    if len(s) > contract.MAX_PATH_CHARS or _CONTROL.search(s) or any(seg in ("", ".", "..") for seg in s.split("/")):
        raise invalid(f"`{key}` must be a plain path inside the repository (no `..`, no empty segments).")
    return s


def repo_spec(c: ExampleClient | None, raw: Any) -> dict[str, str]:
    """{repo, kind, rest} from a name, `<org>/<name>` or a code-host link on SOURCE_CODE_CONSOLE_URL."""
    s = _text(raw).strip("<>`\"'")
    if not s:
        raise invalid("`repo` is required: the repository name, `<org>/<name>`, or a link.")
    owner = c.org if c is not None else None
    if s.lower().startswith(("https://", "http://")):
        parts = urlsplit(s)
        console = urlsplit(c.console_url).hostname if c is not None else None
        if console is None or (parts.hostname or "").lower() != console.lower():
            raise refused("That link isn't on this deployment's code host.")
        segs = [unquote(x) for x in parts.path.split("/") if x and x != "-"]
        if len(segs) < 2:
            raise invalid("`repo` link must point at a repository, pull request, commit or file.")
        link_owner, name, more = segs[0], segs[1], segs[2:]
        kind = _LINK_KINDS.get(more[0], "") if more else ""
        rest = "/".join(more[1:]) if kind else ""
    else:
        link_owner, _, name = s.rpartition("/")
        link_owner = link_owner or (owner or "")
        kind, rest = "", ""
    if owner is not None and link_owner.lower() != owner.lower():
        raise refused(f"Only the {owner} organisation's repositories can be read.")
    if not contract.NAME_SHAPE.fullmatch(name) or not name.strip("."):
        raise invalid("`repo` must be a repository name (letters, digits, `.`, `_`, `-`; not only dots).")
    return {"repo": f"{owner or link_owner}/{name}", "kind": kind, "rest": rest}


def patch_inputs(args: dict) -> dict:
    flt = _text(args.get("path_filter"))
    if len(flt) > 500 or _CONTROL.search(flt):
        raise invalid("`path_filter` must be at most 500 characters.")
    include = args.get("include_patches", True)
    if not isinstance(include, bool):
        raise invalid("`include_patches` must be true or false.")
    return {"path_filter": [p.strip().lower() for p in flt.split(",") if p.strip()], "include_patches": include,
            "max_patch_chars": integer(args, "max_patch_chars", contract.DEFAULT_PATCH_CHARS, 500,
                                       contract.MAX_PATCH_CHARS)}


# --- tools (stubs) ---------------------------------------------------------------------------------------------------

def _get_pull_request(c: ExampleClient, args: dict) -> dict:
    spec = repo_spec(c, args.get("repo"))
    number = integer(args, "number", None, 1, 10**9)
    if number is None and spec["kind"] == "pull" and spec["rest"].split("/")[0].isdigit():
        number = int(spec["rest"].split("/")[0])
    if number is None:
        raise invalid("`number` is required (or pass a pull request link as `repo`).")
    # TODO: call your vendor API: the pull request, its reviews and its files with redacted, budgeted patches.
    return not_implemented("code_get_pull_request", repo=spec["repo"], number=number, **patch_inputs(args))


def _list_pull_requests(c: ExampleClient, args: dict) -> dict:
    spec = repo_spec(c, args.get("repo"))
    state = (_text(args.get("state")) or "open").lower()
    if state not in contract.PR_STATES:
        raise invalid(f"`state` must be one of {', '.join(contract.PR_STATES)}.")
    limit = integer(args, "limit", contract.DEFAULT_PRS, 1, contract.MAX_PRS)
    # TODO: call your vendor API: pull requests in that state, most recently updated first.
    return not_implemented("code_list_pull_requests", repo=spec["repo"], state=state, limit=limit)


def _compare(c: ExampleClient, args: dict) -> dict:
    spec = repo_spec(c, args.get("repo"))
    base, head = ref(args.get("base"), "base"), ref(args.get("head"), "head")
    if not base or not head:
        raise invalid("`base` and `head` are both required (branch, tag or SHA).")
    # TODO: call your vendor API: base...head with commits and redacted, budgeted patches.
    return not_implemented("code_compare", repo=spec["repo"], base=base, head=head, **patch_inputs(args))


def _get_commit(c: ExampleClient, args: dict) -> dict:
    spec = repo_spec(c, args.get("repo"))
    r = ref(args.get("ref"))
    if not r and spec["kind"] == "commit":
        r = ref(spec["rest"].split("/")[0])
    if not r:
        raise invalid("`ref` is required (a commit SHA, or pass a commit link as `repo`).")
    # TODO: call your vendor API: one commit with its signature status and redacted, budgeted patches.
    return not_implemented("code_get_commit", repo=spec["repo"], ref=r, **patch_inputs(args))


def _list_commits(c: ExampleClient, args: dict) -> dict:
    spec = repo_spec(c, args.get("repo"))
    author = _text(args.get("author"))
    if len(author) > 100 or _CONTROL.search(author):
        raise invalid("`author` must be a login or email.")
    # TODO: call your vendor API: commit history (redacted first message lines).
    return not_implemented("code_list_commits", repo=spec["repo"], ref=ref(args.get("ref")),
                           path=path(args.get("path")), author=author,
                           since_days=integer(args, "since_days", None, 1, contract.MAX_SINCE_DAYS),
                           limit=integer(args, "limit", contract.DEFAULT_COMMITS, 1, contract.MAX_COMMITS))


def _get_file(c: ExampleClient, args: dict) -> dict:
    spec = repo_spec(c, args.get("repo"))
    p, r = path(args.get("path")), ref(args.get("ref"))
    if not p and spec["kind"] in ("blob", "tree") and spec["rest"]:
        link_ref, _, link_path = spec["rest"].partition("/")
        r, p = r or ref(link_ref), path(link_path)
    if not p:
        raise invalid("`path` is required (or pass a file link as `repo`).")
    start = integer(args, "start_line", None, 1, 10**7)
    end = integer(args, "end_line", None, 1, 10**7)
    if start is not None and end is not None and end < start:
        raise invalid("`end_line` must not be before `start_line`.")
    # TODO: call your vendor API: the file (redacted, numbered lines, MAX_FILE_CHARS per call, next_start_line) or a
    # directory listing, with `url` at the exact commit SHA and `line_anchor`.
    return not_implemented("code_get_file", repo=spec["repo"], path=p, ref=r, start_line=start, end_line=end)


def _list_files(c: ExampleClient, args: dict) -> dict:
    spec = repo_spec(c, args.get("repo"))
    contains = _text(args.get("contains"))
    if len(contains) > 200 or _CONTROL.search(contains):
        raise invalid("`contains` must be at most 200 characters.")
    # TODO: call your vendor API: the tree at the ref (one request; the tree can be large), filtered and counted.
    return not_implemented("code_list_files", repo=spec["repo"], ref=ref(args.get("ref")),
                           path_prefix=path(args.get("path_prefix"), "path_prefix"), contains=contains.lower(),
                           limit=integer(args, "limit", contract.DEFAULT_FILES, 1, contract.MAX_FILES))


def _search(c: ExampleClient, args: dict) -> dict:
    q = _QUALIFIER.sub(" ", _text(args.get("query"))).strip()
    if not q:
        raise invalid("`query` is required: what to search for.")
    if len(q) > contract.MAX_QUERY_CHARS or _CONTROL.search(q):
        raise invalid(f"`query` must be at most {contract.MAX_QUERY_CHARS} characters.")
    repo = repo_spec(c, args.get("repo"))["repo"] if _text(args.get("repo")) else ""
    # TODO: call your vendor API: code search in the fixed organisation (or the one repo), redacted fragments, paced to
    # the code host's search rate limit.
    return not_implemented("code_search", query=q, repo=repo,
                           limit=integer(args, "limit", contract.DEFAULT_SEARCH, 1, contract.MAX_SEARCH))


def _get_repo(c: ExampleClient, args: dict) -> dict:
    spec = repo_spec(c, args.get("repo"))
    # TODO: call your vendor API: repository facts.
    return not_implemented("code_get_repo", repo=spec["repo"])


_DISPATCH: dict[str, Callable[[ExampleClient, dict], dict]] = {
    "code_get_pull_request": _get_pull_request,
    "code_list_pull_requests": _list_pull_requests,
    "code_compare": _compare,
    "code_get_commit": _get_commit,
    "code_list_commits": _list_commits,
    "code_get_file": _get_file,
    "code_list_files": _list_files,
    "code_search": _search,
    "code_get_repo": _get_repo,
}
assert frozenset(_DISPATCH) == TOOL_NAMES


def run_tool(client: ExampleClient | None, name: str, args: Any, **ctx: Any) -> dict:
    """Run one tool. Never raises; always returns a JSON-serialisable dict with `status`."""
    fn = _DISPATCH.get(name) if isinstance(name, str) else None
    try:
        if fn is None:
            result = {"status": "error", "error_kind": "UNKNOWN_TOOL",
                      "message": f"Unknown tool {str(name)[:80]!r}. Available: {', '.join(_DISPATCH)}."}
        elif not isinstance(args, dict):
            result = invalid("Tool input must be a JSON object.").result
        elif client is None:
            result = {"status": "error", "message": "Source code access is not configured on this host.",
                      "next_step": "Say source code access is unavailable; never invent code or findings."}
        else:
            result = fn(client, args)
    except ToolError as e:
        result = e.result
    except Exception as e:  # noqa: BLE001 - run_tool must never raise
        log.warning("source_code tool %s failed internally: %s", name, type(e).__name__)
        result = {"status": "error", "error_kind": "UNKNOWN", "message": f"Internal tool error ({type(e).__name__}).",
                  "next_step": "Say the code lookup failed; a failure is not evidence about the code."}
    return result
