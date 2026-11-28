"""Simple Streamlit UI: Issues, Softwares, Sources."""
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import pandas as pd
import requests
import streamlit as st

from issues import render_issues

API_URL = os.environ.get("SBOM_API_URL", "https://cgi-s3-client.onrender.com").rstrip("/")
TIMEOUT = 90  # Render free instances can take a while to wake up

st.set_page_config(page_title="Patch Radar for P(r)omelo Bank", layout="wide")
st.markdown(
    """<style>
    header[data-testid="stHeader"],
    [data-testid="stToolbar"],
    [data-testid="stDecoration"] {
        display: none;
    }
    [data-testid="stMainBlockContainer"] {
        padding-top: 2rem;
    }
    </style>""",
    unsafe_allow_html=True,
)


SBOM_TTL = 60  # seconds before a finished SBOM fetch is refreshed


def fetch_sboms(base_url):
    """Return (list of SBOM entries, fetch time). Accepts a plain array or {count, sboms}.
    Runs in a background thread, so it must not call Streamlit."""
    response = requests.get(f"{base_url}/sboms", timeout=TIMEOUT)
    response.raise_for_status()
    payload = response.json()
    entries = payload.get("sboms", []) if isinstance(payload, dict) else payload
    return entries, datetime.now(timezone.utc)


@st.cache_resource
def sbom_loader():
    """Shared across sessions and reruns: one executor and the running/finished fetch per URL."""
    return {"executor": ThreadPoolExecutor(max_workers=2), "lock": threading.Lock(), "jobs": {}}


def sbom_future(base_url, refresh=False):
    """Start the SBOM fetch in the background (unless a fresh or running one exists) and return its future."""
    loader = sbom_loader()
    with loader["lock"]:
        job = loader["jobs"].get(base_url)
        stale = job and job["future"].done() and (
            time.time() - job["started"] > SBOM_TTL or job["future"].exception() is not None)
        if refresh or job is None or stale:
            job = {"future": loader["executor"].submit(fetch_sboms, base_url), "started": time.time()}
            loader["jobs"][base_url] = job
        return job["future"]


KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

# Catalogues of security issues (the sources the CVE watcher also uses)
CATALOGUES = [
    {"Source": "CISA KEV", "Type": "Known exploited vulnerabilities",
     "Operator": "CISA (US)", "Link": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
     "Feed / API": KEV_URL},
    {"Source": "NVD", "Type": "CVE database with CVSS and CPE data",
     "Operator": "NIST (US)", "Link": "https://nvd.nist.gov/",
     "Feed / API": "https://services.nvd.nist.gov/rest/json/cves/2.0"},
    {"Source": "GitHub Advisories", "Type": "Open-source package advisories (GHSA)",
     "Operator": "GitHub", "Link": "https://github.com/advisories",
     "Feed / API": "https://api.github.com/advisories"},
    {"Source": "EUVD", "Type": "EU vulnerability database, exploited vulnerabilities",
     "Operator": "ENISA (EU)", "Link": "https://euvd.enisa.europa.eu/",
     "Feed / API": "https://euvdservices.enisa.europa.eu/api/exploitedvulnerabilities"},
    {"Source": "CERT-Bund", "Type": "Security advisories (WID)",
     "Operator": "BSI (DE)", "Link": "https://wid.cert-bund.de/",
     "Feed / API": "https://wid.cert-bund.de/content/public/securityAdvisory"},
    {"Source": "CIRCL", "Type": "Vulnerability lookup (CVE 5 records)",
     "Operator": "CIRCL (LU)", "Link": "https://vulnerability.circl.lu/",
     "Feed / API": "https://vulnerability.circl.lu/api/vulnerability/last"},
]


@st.cache_data(ttl=3600, show_spinner="Loading CISA KEV catalogue ...")
def load_kev():
    """Return the CISA KEV catalogue as parsed JSON (about 2 MB)."""
    response = requests.get(KEV_URL, timeout=60)
    response.raise_for_status()
    return response.json(), datetime.now(timezone.utc)


def org_name(entity):
    return entity.get("name") if isinstance(entity, dict) else None


def license_text(component):
    names = []
    for item in component.get("licenses") or []:
        lic = item.get("license") or {}
        names.append(lic.get("id") or lic.get("name") or item.get("expression") or "?")
    return ", ".join(names)


def ecosystem(component):
    purl = component.get("purl") or ""
    return purl.split("/")[0].replace("pkg:", "") if purl.startswith("pkg:") else None


def application_row(entry):
    sbom = entry.get("sbom") or {}
    meta = sbom.get("metadata") or {}
    app = meta.get("component") or {}
    components = sbom.get("components") or []
    return {
        "Application": entry.get("name") or app.get("name"),
        "Version": entry.get("version") or app.get("version"),
        "Supplier": org_name(app.get("supplier")) or org_name(meta.get("supplier")),
        "Author": app.get("author"),
        "Components": len(components),
        "Ecosystems": ", ".join(sorted({e for e in map(ecosystem, components) if e})),
        "Licenses": len({license_text(c) for c in components if license_text(c)}),
        "SBOM created": meta.get("timestamp"),
        "Uploaded": entry.get("last_modified"),
        "Spec": f"{sbom.get('bomFormat', '')} {sbom.get('specVersion', '')}".strip(),
    }


def component_rows(entry):
    rows = []
    for c in (entry.get("sbom") or {}).get("components", []):
        rows.append({
            "Name": c.get("name"),
            "Version": c.get("version"),
            "Ecosystem": ecosystem(c),
            "Group": c.get("group"),
            "Supplier": org_name(c.get("supplier")),
            "Author": c.get("author"),
            "License": license_text(c),
            "Has CPE": bool(c.get("cpe")),
            "PURL": c.get("purl"),
        })
    return rows


st.title("Patch Radar for P(r)omelo Bank")
tab_issues, tab_software, tab_sources = st.tabs(["Issues", "Softwares", "Sources"])

# 1. Security report first (blocking, it is the landing tab)
with tab_issues:
    st.subheader("Issues")
    render_issues(API_URL, TIMEOUT)

# 2. Then start the SBOM fetch in the background; the Sources tab renders meanwhile
sboms = sbom_future(API_URL)

with tab_sources:
    st.subheader("Sources")
    st.caption("Catalogues of security issues")
    st.dataframe(
        pd.DataFrame(CATALOGUES), width="stretch", hide_index=True,
        column_config={"Link": st.column_config.LinkColumn("Link"),
                       "Feed / API": st.column_config.LinkColumn("Feed / API")},
    )

    st.markdown("#### CISA Known Exploited Vulnerabilities")
    try:
        kev, kev_fetched = load_kev()
    except (requests.RequestException, ValueError) as exc:
        st.error(f"Could not load the CISA KEV catalogue: {exc}")
    else:
        vulns = kev.get("vulnerabilities", [])
        c1, c2, c3 = st.columns(3)
        c1.metric("Entries", kev.get("count", len(vulns)))
        c2.metric("Catalogue version", kev.get("catalogVersion", "-"))
        c3.metric("Released", (kev.get("dateReleased") or "-")[:10])
        kev_query = st.text_input("Filter KEV (CVE, vendor, product, name)")
        frame = pd.DataFrame([{
            "CVE": v.get("cveID"),
            "Vendor": v.get("vendorProject"),
            "Product": v.get("product"),
            "Name": v.get("vulnerabilityName"),
            "Added": v.get("dateAdded"),
            "Due": v.get("dueDate"),
            "Ransomware": v.get("knownRansomwareCampaignUse"),
            "Details": f"https://nvd.nist.gov/vuln/detail/{v.get('cveID')}",
        } for v in vulns]).sort_values(["Added", "CVE"], ascending=False)
        if kev_query:
            frame = frame[frame.drop(columns=["Details"]).astype(str).apply(
                lambda col: col.str.contains(kev_query, case=False, regex=False)).any(axis=1)]
        st.caption(f"{len(frame)} entries, newest first. Fetched "
                   f"{kev_fetched.strftime('%Y-%m-%d %H:%M:%S')} UTC.")
        st.dataframe(frame.head(200), width="stretch", hide_index=True,
                     column_config={"Details": st.column_config.LinkColumn("Details", display_text="NVD")})

# 3. SBOMs last: wait for the background fetch only after everything else is on screen
with tab_software:
    st.subheader("Softwares")
    error, entries, fetched_at = None, [], None
    with st.spinner("Loading SBOMs from the API in the background ..."):
        try:
            entries, fetched_at = sboms.result()
        except (requests.RequestException, ValueError) as exc:
            error = str(exc)
    if error:
        st.error(f"Could not load SBOMs from {API_URL}/sboms: {error}")
    elif not entries:
        st.warning("The API returned no SBOMs.")
    else:
        left, right = st.columns([5, 1])
        left.caption(f"{len(entries)} SBOMs from {API_URL}/sboms, fetched "
                     f"{fetched_at.strftime('%Y-%m-%d %H:%M:%S')} UTC")
        if right.button("Reload data"):
            sbom_future(API_URL, refresh=True)
            st.rerun()
        apps = pd.DataFrame([application_row(e) for e in entries])
        st.dataframe(apps, width="stretch", hide_index=True)

        labels = [f"{e.get('name')} {e.get('version')}" for e in entries]
        chosen = st.selectbox("Show components of", labels)
        comps = pd.DataFrame(component_rows(entries[labels.index(chosen)]))
        query = st.text_input("Filter components (name, group, supplier, license)")
        if query and not comps.empty:
            mask = comps.drop(columns=["Has CPE"]).astype(str).apply(
                lambda col: col.str.contains(query, case=False, regex=False)).any(axis=1)
            comps = comps[mask]
        st.caption(f"{len(comps)} components")
        st.dataframe(comps, width="stretch", hide_index=True)
