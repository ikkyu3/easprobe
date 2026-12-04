"""GetItemEstimate, Settings and ItemOperations (Fetch) commands."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from . import E, child_text, local
from .sync import BODY_TYPES

AS = "AirSync"
BASE = "AirSyncBase"


# ---------------------------------------------------------------------------
# GetItemEstimate ([MS-ASCMD] 2.2.1.9)
# ---------------------------------------------------------------------------
def build_estimate(
    collection_id: str, sync_key: str, *, version: str, eas_class: str | None = None, filter_type: int | None = None
) -> ET.Element:
    ns = "GetItemEstimate"
    col = E(ns, "Collection")
    if version in ("14.0", "14.1", "16.0", "16.1"):
        # Element order per [MS-ASCMD] 4.9.1: SyncKey, CollectionId, Options(FilterType, Class).
        col.append(E(AS, "SyncKey", sync_key))
        col.append(E(ns, "CollectionId", collection_id))
        if filter_type is not None or eas_class:
            opts = E(AS, "Options")
            if filter_type is not None:
                opts.append(E(AS, "FilterType", str(filter_type)))
            if eas_class:
                opts.append(E(AS, "Class", eas_class))
            col.append(opts)
    else:
        raise ValueError(f"GetItemEstimate request format for protocol version {version} is not implemented")
    return E(ns, "GetItemEstimate", None, E(ns, "Collections", None, col))


@dataclass
class EstimateResult:
    status: int | None
    collection_id: str | None
    estimate: int | None


def parse_estimate(root: ET.Element | None) -> list[EstimateResult]:
    ns = "GetItemEstimate"
    out: list[EstimateResult] = []
    if root is None:
        return out
    for resp in root.findall(f"{{{ns}}}Response"):
        st = child_text(resp, ns, "Status")
        col = resp.find(f"{{{ns}}}Collection")
        est = child_text(col, ns, "Estimate")
        out.append(
            EstimateResult(
                status=int(st) if st and st.isdigit() else None,
                collection_id=child_text(col, ns, "CollectionId"),
                estimate=int(est) if est and est.isdigit() else None,
            )
        )
    return out


# ---------------------------------------------------------------------------
# Settings ([MS-ASCMD] 2.2.1.18)
# ---------------------------------------------------------------------------
def build_settings_get_user_information() -> ET.Element:
    ns = "Settings"
    return E(ns, "Settings", None, E(ns, "UserInformation", None, E(ns, "Get")))


def build_settings_set_device_information(info: dict[str, str]) -> ET.Element:
    ns = "Settings"
    s = E(ns, "Set")
    for key in ("Model", "IMEI", "FriendlyName", "OS", "OSLanguage", "PhoneNumber", "MobileOperator", "UserAgent"):
        if info.get(key):
            s.append(E(ns, key, info[key]))
    return E(ns, "Settings", None, E(ns, "DeviceInformation", None, s))


def build_settings_get_oof() -> ET.Element:
    ns = "Settings"
    return E(ns, "Settings", None, E(ns, "Oof", None, E(ns, "Get", None, E(ns, "BodyType", "Text"))))


@dataclass
class SettingsResult:
    status: int | None
    sections: dict[str, dict[str, object]] = field(default_factory=dict)


def parse_settings(root: ET.Element | None) -> SettingsResult:
    ns = "Settings"
    if root is None:
        return SettingsResult(None)
    st = child_text(root, ns, "Status")
    res = SettingsResult(int(st) if st and st.isdigit() else None)
    for section in root:
        name = local(section)
        if name == "Status":
            continue
        values: dict[str, object] = {}
        for elem in section.iter():
            if elem is section or len(elem):
                continue
            key = local(elem)
            text = (elem.text or "").strip()
            if key in values:
                prev = values[key]
                values[key] = [*prev, text] if isinstance(prev, list) else [prev, text]
            else:
                values[key] = text
        res.sections[name] = values
    return res


# ---------------------------------------------------------------------------
# ItemOperations Fetch ([MS-ASCMD] 2.2.1.10)
# ---------------------------------------------------------------------------
def build_fetch(
    collection_id: str, server_id: str, *, body_type: str = "plain", truncation_size: int = 5120
) -> ET.Element:
    ns = "ItemOperations"
    return E(
        ns,
        "ItemOperations",
        None,
        E(
            ns,
            "Fetch",
            None,
            E(ns, "Store", "Mailbox"),
            E(AS, "CollectionId", collection_id),
            E(AS, "ServerId", server_id),
            E(
                ns,
                "Options",
                None,
                E(
                    BASE,
                    "BodyPreference",
                    None,
                    E(BASE, "Type", BODY_TYPES[body_type]),
                    E(BASE, "TruncationSize", str(truncation_size)),
                ),
            ),
        ),
    )


@dataclass
class FetchResult:
    status: int | None
    server_id: str | None
    fields: dict[str, str] = field(default_factory=dict)
    body_text: str | None = None
    body_size: int | None = None


def parse_fetch(root: ET.Element | None) -> tuple[int | None, list[FetchResult]]:
    ns = "ItemOperations"
    if root is None:
        return None, []
    st = child_text(root, ns, "Status")
    out = []
    for fetch in root.findall(f"{{{ns}}}Response/{{{ns}}}Fetch"):
        fst = child_text(fetch, ns, "Status")
        r = FetchResult(int(fst) if fst and fst.isdigit() else None, child_text(fetch, AS, "ServerId"))
        props = fetch.find(f"{{{ns}}}Properties")
        if props is not None:
            for elem in props:
                if not len(elem):
                    r.fields[local(elem)] = (elem.text or "").strip()
            body = props.find(f"{{{BASE}}}Body")
            if body is not None:
                r.body_text = child_text(body, BASE, "Data")
                size = child_text(body, BASE, "EstimatedDataSize")
                r.body_size = int(size) if size and size.isdigit() else None
        out.append(r)
    return (int(st) if st and st.isdigit() else None), out
