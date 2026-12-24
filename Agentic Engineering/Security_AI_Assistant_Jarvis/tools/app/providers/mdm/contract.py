"""Device management (MDM) domain contract (tool prefix ``mdm_``, env prefix ``MDM``).

Vendor-neutral specification of what the device management specialist can read from the organisation's MDM: which
device a person uses and who uses a device; a device's security posture and inventory (disk encryption, system
integrity protection, gatekeeping, firewall, OS version, local admins, compliance results, installed profiles, group
memberships, custom inventory attributes, installed applications); what the MDM did to it (policy runs, MDM commands
such as lock or erase, assignment changes); which devices have an app or app version; the MDM's app blocklist
(restricted software: does an entry block an app, on which devices); and what a policy, configuration profile or
device group does and whom it targets. Read-only: no write tools and no automatic actions (a person locks, erases,
re-scopes or blocks in the MDM console). An adapter for a real product implements this contract (see ``example.py``)
and must pass ``tests/test_contracts.py`` and ``tests/test_contract_mdm.py``.

Configuration (org.env / tools.env)
-----------------------------------
``MDM_PROVIDER`` (adapter key), ``MDM_BASE_URL`` (bare https origin of the MDM's API), ``MDM_CONSOLE_URL`` (the
console origin, for ``console_url`` links; defaults to the base URL), credentials as ``MDM_CLIENT_ID`` +
``MDM_CLIENT_SECRET`` (an API client) or ``MDM_API_TOKEN``.

Credential scope: an API role with read privileges only (devices and their inventory and history, policies,
configuration profiles, device groups, restricted software). Never one that can send MDM commands or read escrowed
secrets; the adapter's own request allowlist is the second layer.

Identifiers
-----------
A device is named by ``device_id`` (the MDM's id, ``DEVICE_ID_SHAPE``) or ``serial`` (``SERIAL_SHAPE``). Policies,
profiles and groups by ``id`` (``OBJECT_ID_SHAPE``) or exact ``name``.

Common envelope
---------------
Every tool returns a JSON object with ``status``: ``ok`` (searches and lists; an empty list is a real "nothing
matched"), ``found`` / ``not_found`` (one device or object), ``invalid_input`` (nothing sent; fix the input named in
``message``), ``error`` (``message``; a failure is NOT an empty result; a missing API privilege says which), and
``not_implemented`` (the example skeleton). Rows carry ``console_url``. Results cut to fit carry ``truncated: true``.

``mdm_find_devices(user?, serial?, name?, ip?, mac?, udid?, os_version?, not_seen_days?, limit?)``
    Needs at least one criterion; criteria combine with AND. ``devices [{device_id, name, serial, model, os_version,
    assigned_user, assigned_email, last_local_user, last_contact, last_check_in, last_inventory, last_public_ip,
    last_local_ip, managed, supervised, enrollment, disk_encryption, console_url}]``, most recently seen first.

``mdm_get_device(device_id | serial, sections?, attribute_name?, app_name?)``
    ``device {device_id, name, serial, <one object per requested section>}``. ``sections`` from ``SECTIONS`` (default
    ``DEFAULT_SECTIONS``). Never recovery keys, lock PINs or local admin (LAPS) passwords.

``mdm_device_history(device_id | serial, kind?, since?, until?, name_contains?, status?, include_routine?, limit?)``
    ``kind`` from ``HISTORY_KINDS`` (default ``policy_logs``); window default the last ``DEFAULT_HISTORY_DAYS`` days.
    ``counts {by_name: n}`` plus ``events [{time, name, status, detail}]`` newest first. Routine inventory commands
    are hidden unless ``include_routine``. A policy log status is what the device's agent reported: a "completed"
    script can still have failed silently.

``mdm_app_hosts(app_name, version?, limit?)``
    ``versions [{version, devices}]`` and ``devices [{device_id, name, serial, version, console_url}]``: which managed
    devices have an application installed (``*`` wildcard allowed; inventory is as of each device's last update).

``mdm_search_objects(kind, name_contains?, limit?)``
    ``objects [{id, name, kind, smart?}]`` for ``kind`` in ``OBJECT_KINDS``.

``mdm_get_policy(id | name)``
    ``policy {id, name, enabled, category, triggers, frequency, retries, activation, scope {all, groups, devices,
    limitations, exclusions}, packages, scripts [names only], run_command (secrets masked), account_changes,
    maintenance, console_url}``.

``mdm_get_profile(id | name)``
    ``profile {id, name, level, distribution, user_removable, scope, payloads [{type, settings}] (secret-looking
    values and binary data masked), console_url}``.

``mdm_get_group(id | name, limit?)``
    ``group {id, name, smart, criteria, member_count, members [{device_id, name, serial}], console_url}``.

``mdm_restricted_software(apps?, name_contains?)``
    With ``apps`` (up to ``MAX_RESTRICTED_APPS`` names): per app ``{app, blocked, entries [{id, name, process_name,
    exact_match, actions {kill, delete, notify, message}, scope {all, groups, devices, exclusions}, scoped_to_none,
    console_url}], similar_entries}``, matching entries' process names the way the MDM does. Without ``apps``: every
    entry (filtered by ``name_contains``).

Guardrails an implementation MUST enforce
-----------------------------------------
* Read-only by construction: the client sends only its own GETs (plus the credential mint), on an exact path
  allowlist with only its own query keys; anything else is refused before any network I/O. No redirects; proxy env
  ignored.
* Never secrets: the MDM endpoints that serve escrowed secrets through plain reads (disk-encryption recovery keys,
  recovery-lock and device-lock PINs, local admin passwords, the all-sections detail view that includes them) are
  never on the allowlist, and a test pins each refusal. Policies and profiles are returned as curated views: script
  parameter values and bodies never, account password hashes never, payload values under secret-looking keys and all
  binary data (certificates) masked.
* Free-text strings from the MDM (run commands, custom attribute values, profile strings) have ``key=value``,
  ``--flag value``, ``Bearer``, JWT, cloud access key, long hex and bare high-entropy tokens masked: uninstall and
  enrolment passwords are often passed as bare arguments.
* Filter values sent to the MDM are built by the adapter from a strict character set (``FILTER_VALUE_SHAPE``), never
  passed through.
* Each tool call has a request budget (``MAX_REQUESTS_PER_CALL``) and a time budget (``CALL_BUDGET_S``); a 429 or 503
  is retried once; the client caps its own requests per hour (``MAX_REQUESTS_PER_HOUR``). Large reads (a device's full
  command history) have a byte cap.
* The credential and access token never appear in a result, exception message or log line.
* Results are capped (~40 kB) by dropping rows from the end of the longest lists first (``truncated: true``).
"""

from __future__ import annotations

import copy
import re
from typing import Any

PREFIX = "MDM"
TOOL_PREFIX = "mdm_"

SECTIONS = ("general", "hardware", "os", "user", "security", "disk_encryption", "local_accounts", "groups",
            "profiles", "extension_attributes", "applications", "certificates", "software_updates",
            "package_receipts")
DEFAULT_SECTIONS = ("general", "hardware", "os", "user", "security", "disk_encryption")
HISTORY_KINDS = ("policy_logs", "commands", "user_location", "audits", "screen_sharing", "remote", "usage")
HISTORY_STATUSES = ("all", "completed", "failed", "pending")
OBJECT_KINDS = ("policy", "profile", "group")

DEFAULT_DEVICES, MAX_DEVICES = 25, 100
DEFAULT_HISTORY_DAYS, MAX_HISTORY_DAYS = 30, 365
DEFAULT_HISTORY_EVENTS, MAX_HISTORY_EVENTS = 50, 300
DEFAULT_APP_HOSTS, MAX_APP_HOSTS = 100, 500
DEFAULT_OBJECTS, MAX_OBJECTS = 50, 200
DEFAULT_GROUP_MEMBERS, MAX_GROUP_MEMBERS = 100, 500
MAX_RESTRICTED_APPS = 30
MAX_NOT_SEEN_DAYS = 3650
MAX_TEXT = 200
MAX_REQUESTS_PER_CALL = 5
CALL_BUDGET_S = 180
MAX_REQUESTS_PER_HOUR = 400

#: The MDM's device id. Generic; an adapter may narrow it.
DEVICE_ID_SHAPE = re.compile(r"[A-Za-z0-9-]{1,64}", re.ASCII)
#: A hardware serial number.
SERIAL_SHAPE = re.compile(r"[A-Za-z0-9]{8,20}", re.ASCII)
#: A policy, profile or group id.
OBJECT_ID_SHAPE = re.compile(r"[A-Za-z0-9-]{1,64}", re.ASCII)
#: A MAC address (colon, hyphen or no separators).
MAC_SHAPE = re.compile(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|[0-9A-Fa-f]{12}", re.ASCII)
#: A device UDID / hardware UUID.
UDID_SHAPE = re.compile(r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}|[0-9A-Fa-f-]{25,40}",
                        re.ASCII)
#: An OS version, optionally with a trailing wildcard: 15.7.2, 15.*, 14.
OS_VERSION_SHAPE = re.compile(r"\d{1,3}(?:\.\d{1,3}){0,3}(?:\.\*)?|\d{1,3}\*", re.ASCII)
#: The characters a filter value sent to the MDM may contain (user, device and app names; ``*`` wildcards).
FILTER_VALUE_SHAPE = re.compile(r"[A-Za-z0-9 ._@+'()&,*-]{1,200}", re.ASCII)

_ID_PROPS = {
    "device_id": {"type": "string", "description": "The MDM's device id (from mdm_find_devices)."},
    "serial": {"type": "string", "description": "The device's serial number."},
}

TOOLS: list[dict] = [
    {
        "name": "mdm_find_devices",
        "description": (
            "Find managed devices in the MDM. Match by user (email, directory username or local short name; matches "
            "the assigned user and the last local login; `*` wildcard allowed), serial, device name, IP (last public "
            "IP the MDM saw, or the device's own reported address), MAC address, UDID, OS version (`15.7.2` or "
            "`15.*`) or `not_seen_days` (devices not in contact for N days). Criteria combine with AND. Returns one "
            "summary row per device, most recently seen first: id, name, serial, model, OS, assigned user and email, "
            "last local user, last contact, check-in and inventory times, last public and local IP, managed, "
            "supervised, enrollment, disk encryption and the console link. Use it first for any device or person. "
            "Read-only."),
        "input_schema": {"type": "object", "properties": {
            "user": {"type": "string"}, "serial": {"type": "string"}, "name": {"type": "string"},
            "ip": {"type": "string"}, "mac": {"type": "string"}, "udid": {"type": "string"},
            "os_version": {"type": "string"},
            "not_seen_days": {"type": "integer", "description": "Devices whose last contact is older than this."},
            "limit": {"type": "integer", "description": f"Rows to return, 1-{MAX_DEVICES} (default "
                                                        f"{DEFAULT_DEVICES})."}}},
    },
    {
        "name": "mdm_get_device",
        "description": (
            "One device's inventory detail, by device_id or serial. `sections` (default "
            f"{', '.join(DEFAULT_SECTIONS)}): general (enrollment, MDM, last contact/check-in/inventory, IPs, last "
            "users), hardware, os (version, build, disk encryption state), user (assigned user, email, department), "
            "security (system integrity protection, gatekeeping, firewall, secure boot, activation lock, "
            "attestation), disk_encryption (per volume, recovery key validity; never the key), local_accounts (local "
            "users and which are admins), groups (smart/static group memberships), profiles (installed "
            "configuration profiles), extension_attributes (the organisation's custom inventory such as compliance "
            "results, agent versions, installed AI or developer tooling; filter with `attribute_name`), "
            "applications (installed apps with versions and bundle ids; filter with `app_name`), certificates, "
            "software_updates, package_receipts. Recovery keys, lock PINs and local admin passwords are not "
            "available. Read-only."),
        "input_schema": {"type": "object", "properties": {
            **_ID_PROPS,
            "sections": {"type": "array", "items": {"type": "string", "enum": list(SECTIONS)}},
            "attribute_name": {"type": "string", "description": "Only extension attributes whose name contains "
                                                                "this."},
            "app_name": {"type": "string", "description": "Only applications whose name or bundle id contains "
                                                          "this."}}},
    },
    {
        "name": "mdm_device_history",
        "description": (
            "One device's MDM history, by device_id or serial, newest first. `kind`: policy_logs (which policies ran "
            "and whether they completed or failed; default), commands (MDM commands: lock, erase, profile installs "
            "and removals, app installs; routine inventory queries are hidden unless include_routine), "
            "user_location (who the device was assigned to over time), audits, screen_sharing, remote, usage. "
            f"Window `since`/`until` (default the last {DEFAULT_HISTORY_DAYS} days; `now-90d`, ISO times or dates); "
            "`name_contains` filters by policy, command or user text; `status` filters commands (completed, failed, "
            "pending). Returns counts by policy or command plus the events. A policy log status is what the "
            "device's agent reported; a 'completed' script can still have failed silently. Read-only."),
        "input_schema": {"type": "object", "properties": {
            **_ID_PROPS,
            "kind": {"type": "string", "enum": list(HISTORY_KINDS)},
            "since": {"type": "string"}, "until": {"type": "string"},
            "name_contains": {"type": "string"},
            "status": {"type": "string", "enum": list(HISTORY_STATUSES)},
            "include_routine": {"type": "boolean"},
            "limit": {"type": "integer", "description": f"Events to return, 1-{MAX_HISTORY_EVENTS} (default "
                                                        f"{DEFAULT_HISTORY_EVENTS})."}}},
    },
    {
        "name": "mdm_app_hosts",
        "description": (
            "Which managed devices have an application installed, from MDM inventory, with a count per version. "
            "`app_name` is the bundle name the MDM inventories (`Example.app`; case-insensitive; `*` wildcard such "
            "as `Editor*`). Optional `version` lists only devices with that exact version. Returns versions with "
            "counts and the devices (id, name, serial, link). Use mdm_find_devices with a serial to get a device's "
            "user. Inventory is as of each device's last inventory update, usually within a day. Read-only."),
        "input_schema": {"type": "object", "properties": {
            "app_name": {"type": "string"}, "version": {"type": "string"},
            "limit": {"type": "integer", "description": f"Devices to list, 1-{MAX_APP_HOSTS} (default "
                                                        f"{DEFAULT_APP_HOSTS})."}},
            "required": ["app_name"]},
    },
    {
        "name": "mdm_search_objects",
        "description": ("Find MDM policies, configuration profiles or device groups by part of their name. Returns "
                        "ids and names (and whether a group is smart). Use before mdm_get_policy, mdm_get_profile "
                        "or mdm_get_group when you only know roughly what it's called. Read-only."),
        "input_schema": {"type": "object", "properties": {
            "kind": {"type": "string", "enum": list(OBJECT_KINDS)},
            "name_contains": {"type": "string"},
            "limit": {"type": "integer", "description": f"1-{MAX_OBJECTS} (default {DEFAULT_OBJECTS})."}},
            "required": ["kind"]},
    },
    {
        "name": "mdm_get_policy",
        "description": (
            "One MDM policy by `id` or exact `name`: enabled, category, triggers (check-in, login, enrollment, "
            "custom event, self service), frequency, retries, activation dates, scope (groups, devices, limitations "
            "and exclusions), packages, scripts (names only; parameter values are never returned), the run command "
            "(secrets masked), local account changes, maintenance steps and the console link. Read-only."),
        "input_schema": {"type": "object", "properties": {"id": {"type": "string"}, "name": {"type": "string"}}},
    },
    {
        "name": "mdm_get_profile",
        "description": (
            "One configuration profile by `id` or exact `name`: level, distribution, whether users can remove it, "
            "scope (groups, devices, exclusions) and each payload's type and settings (secret-looking values and "
            "certificate data masked), plus the console link. Use it to see what a profile enforces (restrictions, "
            "system extensions, privacy permissions, gatekeeping, disk encryption, network or VPN settings). "
            "Read-only."),
        "input_schema": {"type": "object", "properties": {"id": {"type": "string"}, "name": {"type": "string"}}},
    },
    {
        "name": "mdm_get_group",
        "description": (
            "One device group by `id` or exact `name`: smart or static, a smart group's criteria, member count and "
            f"members (id, name, serial; up to `limit`, default {DEFAULT_GROUP_MEMBERS}, max {MAX_GROUP_MEMBERS}), "
            "plus the console link. Read-only."),
        "input_schema": {"type": "object", "properties": {
            "id": {"type": "string"}, "name": {"type": "string"},
            "limit": {"type": "integer", "description": f"Members to list, 0-{MAX_GROUP_MEMBERS} (default "
                                                        f"{DEFAULT_GROUP_MEMBERS})."}}},
    },
    {
        "name": "mdm_restricted_software",
        "description": (
            f"The MDM's restricted software (the app blocklist). With `apps` (up to {MAX_RESTRICTED_APPS} names: "
            "`Example.app`, `Example Browser`), says for each whether an entry blocks it, matching the entry's "
            "process name the way the MDM does, with the entry's id, name, process name, exact-match flag, actions "
            "(kill the process, delete the app, notify the user, message), scope (all devices, groups, devices, "
            "exclusions), whether it is scoped to no devices, and the console link; near misses are listed as "
            "`similar_entries`. Without `apps`, lists every entry (filter with `name_contains`). Use it for any "
            "question about whether an app is blocked, before recommending a block. Read-only."),
        "input_schema": {"type": "object", "properties": {
            "apps": {"type": "array", "items": {"type": "string"},
                     "description": f"App names to check, up to {MAX_RESTRICTED_APPS}."},
            "name_contains": {"type": "string", "description": "Without `apps`: only entries whose name or "
                                                               "process name contains this."}}},
    },
]

WRITE_TOOLS: list[dict] = []
LIST_TOOLS: list[dict] = []

TOOL_NAMES = frozenset(t["name"] for t in TOOLS)
ALL_TOOL_NAMES = TOOL_NAMES


def tool(name: str) -> dict[str, Any] | None:
    """The schema for one tool of this domain, or None."""
    return next((copy.deepcopy(t) for t in TOOLS if t["name"] == name), None)
