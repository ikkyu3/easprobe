"""Code page lookup helpers built on top of the [MS-ASWBXML] tables."""

from __future__ import annotations

from dataclasses import dataclass, field

from ._codepage_data import CODE_PAGE_DATA

#: Namespace used for EAS Inspector's own annotations in XML (never sent on the wire).
INSPECTOR_NS = "urn:eas-inspector:wbxml"
#: Namespace used for tokens that could not be resolved when decoding leniently.
UNKNOWN_NS = "urn:eas-inspector:unknown"

# Alternative spellings that appear in the specifications or in the wild.
# [MS-ASWBXML] calls code page 16 "Gal" while [MS-ASCMD] 2.2.4 uses "GAL";
# several spec examples write namespaces with a trailing colon ("AirSync:").
_NAMESPACE_ALIASES = {"gal": "GAL"}

# Tag spellings used by other spec documents for the same token.
# [MS-ASWBXML] prints "Att0id" (digit zero) for Email 0x09; [MS-ASEMAIL] names it AttOid.
# [MS-ASPROV] writes "AllowWifi" while [MS-ASWBXML] writes "AllowWiFi".
_TAG_ALIASES = {("Email", "AttOid"): "Att0id"}


@dataclass(frozen=True)
class Tag:
    page: int
    token: int
    namespace: str
    name: str
    versions: str

    @property
    def clark(self) -> str:
        return f"{{{self.namespace}}}{self.name}"


@dataclass
class CodePage:
    number: int
    namespace: str
    by_token: dict[int, Tag] = field(default_factory=dict)
    by_name: dict[str, Tag] = field(default_factory=dict)
    by_lower_name: dict[str, Tag] = field(default_factory=dict)


def _build() -> tuple[dict[int, CodePage], dict[str, CodePage]]:
    by_number: dict[int, CodePage] = {}
    by_ns: dict[str, CodePage] = {}
    for number, (namespace, tokens) in CODE_PAGE_DATA.items():
        page = CodePage(number=number, namespace=namespace)
        for token, (name, versions) in tokens.items():
            tag = Tag(number, token, namespace, name, versions)
            page.by_token[token] = tag
            page.by_name[name] = tag
            page.by_lower_name[name.lower()] = tag
        by_number[number] = page
        by_ns[namespace.lower()] = page
    return by_number, by_ns


PAGES_BY_NUMBER, _PAGES_BY_LOWER_NS = _build()


def normalize_namespace(namespace: str) -> str:
    """Return the canonical EAS namespace name for *namespace*.

    Accepts the trailing-colon form used in some spec examples ("AirSync:")
    and case variations ("Gal"/"GAL"). Unknown namespaces are returned
    unchanged (minus a trailing colon).
    """
    ns = namespace.strip()
    if ns.endswith(":"):
        ns = ns[:-1]
    lower = ns.lower()
    lower = _NAMESPACE_ALIASES.get(lower, lower).lower()
    page = _PAGES_BY_LOWER_NS.get(lower)
    return page.namespace if page else ns


def page_for_namespace(namespace: str) -> CodePage | None:
    return _PAGES_BY_LOWER_NS.get(normalize_namespace(namespace).lower())


def lookup_tag(namespace: str, name: str) -> Tag | None:
    """Find the tag for ``namespace``/``name``; exact match first, then case-insensitive."""
    page = page_for_namespace(namespace)
    if page is None:
        return None
    alias = _TAG_ALIASES.get((page.namespace, name))
    if alias:
        name = alias
    tag = page.by_name.get(name)
    if tag is None:
        tag = page.by_lower_name.get(name.lower())
    return tag


def lookup_token(page: int, token: int) -> Tag | None:
    cp = PAGES_BY_NUMBER.get(page)
    if cp is None:
        return None
    return cp.by_token.get(token)


def namespaces() -> list[str]:
    return [PAGES_BY_NUMBER[n].namespace for n in sorted(PAGES_BY_NUMBER)]


#: Preferred XML prefixes, following the convention of [MS-ASCMD] section 2.2.4.
PREFERRED_PREFIXES: dict[str, str] = {
    "AirSync": "airsync",
    "Contacts": "contacts",
    "Email": "email",
    "AirNotify": "airnotify",
    "Calendar": "calendar",
    "Move": "move",
    "GetItemEstimate": "getitemestimate",
    "FolderHierarchy": "folderhierarchy",
    "MeetingResponse": "meetingresponse",
    "Tasks": "tasks",
    "ResolveRecipients": "resolverecipients",
    "ValidateCert": "validatecert",
    "Contacts2": "contacts2",
    "Ping": "ping",
    "Provision": "provision",
    "Search": "search",
    "GAL": "gal",
    "AirSyncBase": "airsyncbase",
    "Settings": "settings",
    "DocumentLibrary": "documentlibrary",
    "ItemOperations": "itemoperations",
    "ComposeMail": "composemail",
    "Email2": "email2",
    "Notes": "notes",
    "RightsManagement": "rm",
    "Find": "find",
    INSPECTOR_NS: "wbxml",
    UNKNOWN_NS: "unknown",
}
