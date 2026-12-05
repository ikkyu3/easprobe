"""FolderSync command ([MS-ASCMD] 2.2.1.5)."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from ..session import DeviceState, Folder
from . import E, child_text

NS = "FolderHierarchy"

#: [MS-ASCMD] 2.2.3.186.3 Type (FolderSync)
FOLDER_TYPES = {
    1: "User-created folder (generic)",
    2: "Inbox",
    3: "Drafts",
    4: "Deleted Items",
    5: "Sent Items",
    6: "Outbox",
    7: "Tasks",
    8: "Calendar",
    9: "Contacts",
    10: "Notes",
    11: "Journal",
    12: "User-created Mail folder",
    13: "User-created Calendar folder",
    14: "User-created Contacts folder",
    15: "User-created Tasks folder",
    16: "User-created Journal folder",
    17: "User-created Notes folder",
    18: "Unknown folder type",
    19: "Recipient information cache",
}

#: Folder type -> AirSync class used for Sync/GetItemEstimate.
FOLDER_CLASS = {
    1: "Email",
    2: "Email",
    3: "Email",
    4: "Email",
    5: "Email",
    6: "Email",
    12: "Email",
    7: "Tasks",
    15: "Tasks",
    8: "Calendar",
    13: "Calendar",
    9: "Contacts",
    14: "Contacts",
    10: "Notes",
    17: "Notes",
}


def build(sync_key: str) -> ET.Element:
    return E(NS, "FolderSync", None, E(NS, "SyncKey", sync_key))


@dataclass
class FolderSyncResult:
    status: int | None
    sync_key: str | None
    added: list[Folder] = field(default_factory=list)
    updated: list[Folder] = field(default_factory=list)
    deleted: list[str] = field(default_factory=list)


def _folder(elem: ET.Element) -> Folder:
    t = child_text(elem, NS, "Type") or "18"
    return Folder(
        server_id=child_text(elem, NS, "ServerId") or "",
        parent_id=child_text(elem, NS, "ParentId") or "",
        display_name=child_text(elem, NS, "DisplayName") or "",
        type=int(t) if t.isdigit() else 18,
    )


def parse(root: ET.Element | None) -> FolderSyncResult:
    if root is None:
        return FolderSyncResult(None, None)
    st = child_text(root, NS, "Status")
    res = FolderSyncResult(int(st) if st and st.isdigit() else None, child_text(root, NS, "SyncKey"))
    changes = root.find(f"{{{NS}}}Changes")
    if changes is not None:
        for c in changes:
            tag = c.tag.rpartition("}")[2]
            if tag == "Add":
                res.added.append(_folder(c))
            elif tag == "Update":
                res.updated.append(_folder(c))
            elif tag == "Delete":
                res.deleted.append(child_text(c, NS, "ServerId") or "")
    return res


def apply(state: DeviceState, res: FolderSyncResult, *, initial: bool) -> None:
    """Apply a successful FolderSync result to the stored hierarchy."""
    if initial:
        state.folders.clear()
        state.collections.clear()
    for f in res.added + res.updated:
        state.folders[f.server_id] = f
    for sid in res.deleted:
        state.folders.pop(sid, None)
        state.collections.pop(sid, None)
    if res.sync_key:
        state.folder_sync_key = res.sync_key
