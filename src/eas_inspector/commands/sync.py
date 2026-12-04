"""Sync command ([MS-ASCMD] 2.2.1.21) - read-only download of items.

Only server -> client changes are requested (GetChanges). The tool never
uploads Add/Change/Delete commands from this module.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from . import E, child_text, local

NS = "AirSync"
BASE = "AirSyncBase"

MAX_WINDOW_SIZE = 100
BODY_TYPES = {"plain": "1", "html": "2", "rtf": "3", "mime": "4"}


def build_initial(collection_id: str) -> ET.Element:
    """SyncKey 0 request that primes the sync state for a collection."""
    return E(
        NS,
        "Sync",
        None,
        E(
            NS,
            "Collections",
            None,
            E(NS, "Collection", None, E(NS, "SyncKey", "0"), E(NS, "CollectionId", collection_id)),
        ),
    )


def build_get_changes(
    collection_id: str,
    sync_key: str,
    *,
    window_size: int = 5,
    filter_type: int | None = None,
    body_type: str = "plain",
    truncation_size: int = 1024,
    eas_class: str | None = None,
    version: str = "14.1",
) -> ET.Element:
    if not 1 <= window_size <= MAX_WINDOW_SIZE:
        raise ValueError(f"window size must be between 1 and {MAX_WINDOW_SIZE}")
    options = E(NS, "Options")
    if eas_class and version in ("14.0", "14.1", "16.0", "16.1") and eas_class == "SMS":
        # Class under Options is only needed to select non-default classes (e.g. SMS).
        options.append(E(NS, "Class", eas_class))
    if filter_type is not None:
        options.append(E(NS, "FilterType", str(filter_type)))
    options.append(
        E(
            BASE,
            "BodyPreference",
            None,
            E(BASE, "Type", BODY_TYPES[body_type]),
            E(BASE, "TruncationSize", str(truncation_size)),
        )
    )
    collection = E(
        NS,
        "Collection",
        None,
        E(NS, "SyncKey", sync_key),
        E(NS, "CollectionId", collection_id),
        E(NS, "DeletesAsMoves", "1"),
        E(NS, "GetChanges"),
        E(NS, "WindowSize", str(window_size)),
        options,
    )
    return E(NS, "Sync", None, E(NS, "Collections", None, collection))


@dataclass
class SyncItem:
    action: str
    server_id: str
    eas_class: str | None
    fields: dict[str, str] = field(default_factory=dict)
    body_size: int | None = None
    body_truncated: bool | None = None
    body_text: str | None = None


@dataclass
class SyncCollectionResult:
    collection_id: str | None
    status: int | None
    sync_key: str | None
    more_available: bool
    items: list[SyncItem] = field(default_factory=list)


_SUMMARY_FIELDS = (
    ("Email", "Subject"),
    ("Email", "From"),
    ("Email", "To"),
    ("Email", "DateReceived"),
    ("Email", "Read"),
    ("Email", "MessageClass"),
    ("Calendar", "Subject"),
    ("Calendar", "StartTime"),
    ("Contacts", "FileAs"),
    ("Tasks", "Subject"),
    ("Notes", "Subject"),
)


def _item(action: str, elem: ET.Element) -> SyncItem:
    item = SyncItem(action, child_text(elem, NS, "ServerId") or "", child_text(elem, NS, "Class"))
    data = elem.find(f"{{{NS}}}ApplicationData")
    if data is not None:
        for ns, name in _SUMMARY_FIELDS:
            v = child_text(data, ns, name)
            if v is not None:
                item.fields[name] = v
        body = data.find(f"{{{BASE}}}Body")
        if body is not None:
            size = child_text(body, BASE, "EstimatedDataSize")
            item.body_size = int(size) if size and size.isdigit() else None
            item.body_truncated = child_text(body, BASE, "Truncated") == "1"
            item.body_text = child_text(body, BASE, "Data")
    return item


def parse(root: ET.Element | None) -> list[SyncCollectionResult]:
    out: list[SyncCollectionResult] = []
    if root is None:
        return out
    for col in root.findall(f"{{{NS}}}Collections/{{{NS}}}Collection"):
        st = child_text(col, NS, "Status")
        res = SyncCollectionResult(
            collection_id=child_text(col, NS, "CollectionId"),
            status=int(st) if st and st.isdigit() else None,
            sync_key=child_text(col, NS, "SyncKey"),
            more_available=col.find(f"{{{NS}}}MoreAvailable") is not None,
        )
        cmds = col.find(f"{{{NS}}}Commands")
        if cmds is not None:
            for c in cmds:
                res.items.append(_item(local(c), c))
        out.append(res)
    return out
