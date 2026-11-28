"""Issues tab: security findings from the security-report API (GET /security-report).
Each report holds an executive summary and a list of findings. The latest report is shown.
"""
from datetime import date, datetime, timezone
import requests
import streamlit as st

SEVERITY_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}
SEVERITY_COLOR = {"Critical": "red", "High": "orange", "Medium": "yellow", "Low": "blue"}
SEVERITY_BY_LEVEL = {v: k for k, v in SEVERITY_ORDER.items()}


@st.cache_data(ttl=60, show_spinner="Loading security report from the API ...")
def load_reports(base_url, timeout):
    """Return (list of report entries, fetch time). Accepts a plain array or {count, reports}."""
    response = requests.get(f"{base_url}/security-report", timeout=timeout)
    response.raise_for_status()
    payload = response.json()
    reports = payload.get("reports", []) if isinstance(payload, dict) else payload
    return reports, datetime.now(timezone.utc)


def severity_label(finding):
    return finding.get("severity_label") or SEVERITY_BY_LEVEL.get(finding.get("severity_level"), "Unknown")


def prepared(report):
    """Flatten the findings of one report into rows with the fields the UI needs."""
    rows = []
    for f in (report.get("report") or {}).get("findings") or []:
        row = dict(f)
        row["severity"] = severity_label(f)
        row["rank"] = SEVERITY_ORDER.get(row["severity"], 0)
        deadline = f.get("patch_deadline")
        try:
            row["overdue"] = bool(deadline) and date.fromisoformat(deadline) < date.today()
        except ValueError:
            row["overdue"] = False
        rows.append(row)
    return rows


SORTS = {
    "Severity": lambda r: (r["rank"], r.get("patch_deadline") or ""),
    "Patch deadline": lambda r: r.get("patch_deadline") or "9999-12-31",
    "CVE": lambda r: r.get("cve_id") or "",
    "Application": lambda r: (r.get("application") or "").lower(),
    "Component": lambda r: (r.get("component") or "").lower(),
}


def filter_and_sort(rows, query="", severities=(), applications=(), components=(), processes=(),
                    assessments=(), sort_by="Severity", ascending=False):
    q = query.strip().lower()
    out = []
    for r in rows:
        if q and q not in " ".join(str(r.get(k) or "") for k in (
                "cve_id", "application", "component", "business_process", "recommended_action", "risk_if_missed")).lower():
            continue
        if severities and r["severity"] not in severities:
            continue
        if applications and r.get("application") not in applications:
            continue
        if components and r.get("component") not in components:
            continue
        if processes and r.get("business_process") not in processes:
            continue
        if assessments and r.get("version_assessment") not in assessments:
            continue
        out.append(r)
    return sorted(out, key=SORTS[sort_by], reverse=not ascending)


def render_card(r):
    with st.container(border=True):
        badges = [f":{SEVERITY_COLOR.get(r['severity'], 'gray')}-badge[{r['severity']}]"]
        if r.get("version_assessment"):
            badges.append(f":violet-badge[{r['version_assessment'].replace('_', ' ')}]")
        if r["overdue"]:
            badges.append(":orange-badge[Patch deadline passed]")
        st.markdown(" ".join(badges))
        st.markdown(f"#### {r.get('component') or '-'} {r.get('installed_version') or ''}")
        cve = r.get("cve_id") or "-"
        title = f"[{cve}]({r['source_url']})" if r.get("source_url") else cve
        st.markdown(f"{title} · {r.get('application') or '-'} · {r.get('business_process') or '-'}")

        left, arrow, right = st.columns([5, 1, 5], vertical_alignment="center")
        left.error(f"**Affected software**  \n"
                   f"Application: **{r.get('application') or '-'}**  \n"
                   f"Component: **{r.get('component') or '-'} {r.get('installed_version') or ''}**")
        arrow.markdown("<h2 style='text-align:center'>➜</h2>", unsafe_allow_html=True)
        if r.get("fixed_version"):
            right.success(f"**Software to patch**  \n"
                          f"Upgrade **{r.get('component')}** to **{r['fixed_version']}**  \n"
                          f"Then rebuild and redeploy **{r.get('application')}**.")
        else:
            right.warning("**No fixed version available**  \nApply the containment measures below.")

        m1, m2, m3 = st.columns(3)
        m1.metric("Installed version", r.get("installed_version") or "-")
        m2.metric("Fixed in", r.get("fixed_version") or "-")
        m3.metric("Patch deadline", r.get("patch_deadline") or "-")

        if r.get("version_assessment_reason"):
            st.markdown(f"**Version check**  \n{r['version_assessment_reason']}")
        if r.get("risk_if_missed"):
            st.markdown(f"**Risk if missed**  \n{r['risk_if_missed']}")
        if r.get("recommended_action"):
            st.info(f"**Recommended action:** {r['recommended_action']}")
        if r.get("mitigations"):
            with st.expander("Mitigations"):
                for m in r["mitigations"]:
                    st.markdown(f"- {m}")


def render_issues(base_url, timeout):
    try:
        reports, fetched_at = load_reports(base_url, timeout)
    except (requests.RequestException, ValueError) as exc:
        st.error(f"Could not load the security report: {exc}")
        return
    if not reports:
        st.info("The API returned no security reports.")
        return

    latest = max(reports, key=lambda x: x.get("last_modified") or "")
    body = latest.get("report") or {}
    rows = prepared(latest)
    overall = SEVERITY_BY_LEVEL.get(body.get("overall_severity_level"), "Unknown")
    st.caption(f"Report {latest.get('name')} · last modified {latest.get('last_modified')} · "
               f"fetched {fetched_at.strftime('%Y-%m-%d %H:%M:%S')} UTC")
    if body.get("executive_summary"):
        st.markdown(f":{SEVERITY_COLOR.get(overall, 'gray')}-badge[Overall: {overall}]")
        st.write(body["executive_summary"])

    with st.expander("Filter and sort", expanded=True):
        a, b, c = st.columns([2, 1, 1])
        query = a.text_input("Search", placeholder="CVE, application, component, process, action", key="iss_q")
        sort_by = b.selectbox("Sort by", list(SORTS), key="iss_sort")
        ascending = c.toggle("Ascending", value=False, key="iss_asc")
        d, e, f = st.columns(3)
        severities = d.multiselect("Severity", list(SEVERITY_ORDER), key="iss_sev")
        applications = e.multiselect("Application", sorted({r["application"] for r in rows if r.get("application")}), key="iss_app")
        components = f.multiselect("Component", sorted({r["component"] for r in rows if r.get("component")}), key="iss_comp")
        g, h = st.columns(2)
        processes = g.multiselect("Business process", sorted({r["business_process"] for r in rows if r.get("business_process")}), key="iss_proc")
        assessments = h.multiselect("Version assessment", sorted({r["version_assessment"] for r in rows if r.get("version_assessment")}), key="iss_assess")
    shown = filter_and_sort(rows, query, severities, applications, components, processes, assessments, sort_by, ascending)

    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Shown", f"{len(shown)} / {len(rows)}")
    k2.metric("Critical", sum(r["severity"] == "Critical" for r in shown))
    k3.metric("No fix available", sum(not r.get("fixed_version") for r in shown))
    k4.metric("Deadline passed", sum(r["overdue"] for r in shown))
    if not shown:
        st.info("No issues match the current filters.")
    for r in shown:
        render_card(r)
