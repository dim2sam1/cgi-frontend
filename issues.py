"""Mockup of the Issues tab: security issue cards with filtering and sorting.

All data below is SAMPLE DATA. The CVE ids, affected ranges and the KEV facts refer to real
public advisories, but scores (EPSS), statuses, owners, exposure and application
criticality are made up for the mockup.
"""
from datetime import date

import pandas as pd
import streamlit as st

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
SEVERITY_COLOR = {"CRITICAL": "red", "HIGH": "orange", "MEDIUM": "yellow", "LOW": "blue"}
STATUS_COLOR = {"New": "blue", "In review": "violet", "Change planned": "green",
                "Risk accepted": "gray", "False positive": "gray"}
CLOSED = {"Risk accepted", "False positive"}
EXPOSURE_POINTS = {"Internet": 15, "Partner": 10, "Internal": 5}
CONFIDENCE = {"purl": 1.0, "cpe": 0.8, "name": 0.6}
CONFIDENCE_TEXT = {"purl": "package URL (exact)", "cpe": "CPE (product level)", "name": "name only (needs review)"}

# fmt: off
ISSUES = [
    dict(cve="CVE-2021-44228", vendor="Apache", product="Log4j2 (log4j-core)", installed="2.14.1", fixed="2.17.1",
         affected="2.0-beta9 to 2.14.1", cvss=10.0, epss=0.97, kev=True, kev_due="2021-12-24", ransomware=True,
         published="2021-12-10", application="core-banking-suite 12.4.1", app_criticality=5, exposure="Partner",
         match="purl", version_check="affected", status="In review", owner="Team Kernbanksystem",
         purl="pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", sources=["CISA KEV", "NVD", "GitHub Advisories"],
         description="Log4Shell: JNDI lookups in log messages let an unauthenticated attacker load and run remote code.",
         evaluation="Actively exploited and used in ransomware campaigns. The installed version is inside the affected range. "
                    "The core banking logs user-supplied values, so the vulnerable path is reachable.",
         recommendation="Upgrade log4j-core and log4j-api to 2.17.1 or later. Until then set log4j2.formatMsgNoLookups=true and block outbound LDAP/RMI at the firewall.",
         references=["https://nvd.nist.gov/vuln/detail/CVE-2021-44228", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"]),
    dict(cve="CVE-2021-44228", vendor="Apache", product="Log4j2 (log4j-core)", installed="2.14.1", fixed="2.17.1",
         affected="2.0-beta9 to 2.14.1", cvss=10.0, epss=0.97, kev=True, kev_due="2021-12-24", ransomware=True,
         published="2021-12-10", application="sepa-payment-engine 7.1.3", app_criticality=5, exposure="Partner",
         match="purl", version_check="affected", status="New", owner="Team Zahlungsverkehr",
         purl="pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", sources=["CISA KEV", "NVD"],
         description="Log4Shell: JNDI lookups in log messages let an unauthenticated attacker load and run remote code.",
         evaluation="Same component and version as in core-banking-suite. The payment engine receives partner messages "
                    "(SEPA files) that may end up in logs.",
         recommendation="Upgrade to 2.17.1 or later in the same change as core-banking-suite. Check the logs for ${jndi: strings.",
         references=["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"]),
    dict(cve="CVE-2022-22965", vendor="VMware", product="Spring Framework (spring-beans)", installed="5.3.17", fixed="5.3.18",
         affected="5.3.0 to 5.3.17", cvss=9.8, epss=0.97, kev=True, kev_due="2022-04-25", ransomware=False,
         published="2022-03-31", application="core-banking-suite 12.4.1", app_criticality=5, exposure="Partner",
         match="purl", version_check="affected", status="Change planned", owner="Team Kernbanksystem",
         purl="pkg:maven/org.springframework/spring-beans@5.3.17", sources=["CISA KEV", "NVD"],
         description="Spring4Shell: data binding on JDK 9+ allows remote code execution through class loader properties.",
         evaluation="Version is affected. Exploitation also needs JDK 9+ and a WAR deployment on Tomcat. "
                    "The deployment type has not been confirmed yet.",
         recommendation="Upgrade spring-beans, spring-core, spring-web and spring-jcl to 5.3.18 or later together. Confirm the JDK version and packaging.",
         references=["https://nvd.nist.gov/vuln/detail/CVE-2022-22965"]),
    dict(cve="CVE-2022-42889", vendor="Apache", product="Commons Text", installed="1.9", fixed="1.10.0",
         affected="1.5 to 1.9", cvss=9.8, epss=0.62, kev=False, kev_due=None, ransomware=False,
         published="2022-10-13", application="core-banking-suite 12.4.1", app_criticality=5, exposure="Partner",
         match="cpe", version_check="affected", status="In review", owner="Team Kernbanksystem",
         purl="pkg:maven/org.apache.commons/commons-text@1.9", sources=["NVD", "GitHub Advisories"],
         description="Text4Shell: string interpolation can run scripts and DNS or URL lookups when untrusted input is interpolated.",
         evaluation="Only exploitable if the application passes untrusted input to StringSubstitutor.createInterpolator(). "
                    "A code search is needed to confirm this.",
         recommendation="Upgrade to 1.10.0 or later. In parallel search the code for StringSubstitutor.",
         references=["https://nvd.nist.gov/vuln/detail/CVE-2022-42889"]),
    dict(cve="CVE-2022-1471", vendor="SnakeYAML", product="SnakeYAML", installed="1.30", fixed="2.0",
         affected="up to 1.33", cvss=9.8, epss=0.35, kev=False, kev_due=None, ransomware=False,
         published="2022-12-01", application="core-banking-suite 12.4.1", app_criticality=5, exposure="Partner",
         match="purl", version_check="affected", status="New", owner="Team Kernbanksystem",
         purl="pkg:maven/org.yaml/snakeyaml@1.30", sources=["NVD", "GitHub Advisories"],
         description="The default Constructor allows arbitrary object creation, which can lead to remote code execution when parsing untrusted YAML.",
         evaluation="Risk depends on whether untrusted YAML is parsed. Only internal configuration files are expected here.",
         recommendation="Upgrade to 2.0 or later. If an upgrade is blocked, use SafeConstructor for all loads.",
         references=["https://nvd.nist.gov/vuln/detail/CVE-2022-1471"]),
    dict(cve="CVE-2020-14343", vendor="PyYAML", product="PyYAML", installed="5.3.1", fixed="5.4",
         affected="up to 5.3.1", cvss=9.8, epss=0.12, kev=False, kev_due=None, ransomware=False,
         published="2021-02-09", application="fraud-detection-engine 4.0.0", app_criticality=4, exposure="Internal",
         match="purl", version_check="affected", status="In review", owner="Team Betrugserkennung",
         purl="pkg:pypi/PyYAML@5.3.1", sources=["NVD", "GitHub Advisories"],
         description="Incomplete fix for CVE-2020-1747: full_load and FullLoader can still run arbitrary code from crafted YAML.",
         evaluation="Rated critical, but the engine is internal only. Exploitation needs the attacker to control a YAML file that is loaded with FullLoader.",
         recommendation="Upgrade to 5.4 or later and replace yaml.load without Loader by yaml.safe_load.",
         references=["https://nvd.nist.gov/vuln/detail/CVE-2020-14343"]),
    dict(cve="CVE-2021-33503", vendor="urllib3", product="urllib3", installed="1.26.4", fixed="1.26.5",
         affected="1.25.4 to 1.26.4", cvss=7.5, epss=0.01, kev=False, kev_due=None, ransomware=False,
         published="2021-06-29", application="fraud-detection-engine 4.0.0", app_criticality=4, exposure="Internal",
         match="purl", version_check="affected", status="New", owner="Team Betrugserkennung",
         purl="pkg:pypi/urllib3@1.26.4", sources=["NVD", "GitHub Advisories"],
         description="A URL with many @ characters makes the authority parser slow (ReDoS) and can block a worker.",
         evaluation="Denial of service only. It needs an attacker-controlled URL. Low exploit likelihood for an internal service.",
         recommendation="Upgrade to 1.26.5 or later in the next regular dependency update.",
         references=["https://nvd.nist.gov/vuln/detail/CVE-2021-33503"]),
    dict(cve="CVE-2023-32681", vendor="Python Software Foundation", product="requests", installed="2.25.0", fixed="2.31.0",
         affected="2.3.0 to 2.30.0", cvss=6.1, epss=0.02, kev=False, kev_due=None, ransomware=False,
         published="2023-05-22", application="fraud-detection-engine 4.0.0", app_criticality=4, exposure="Internal",
         match="purl", version_check="affected", status="Change planned", owner="Team Betrugserkennung",
         purl="pkg:pypi/requests@2.25.0", sources=["NVD", "GitHub Advisories"],
         description="The Proxy-Authorization header can leak to the destination server when a request is redirected from HTTPS to HTTP.",
         evaluation="Only relevant if the engine uses an authenticated proxy and follows redirects to unencrypted targets.",
         recommendation="Upgrade to 2.31.0 or later.",
         references=["https://nvd.nist.gov/vuln/detail/CVE-2023-32681"]),
    dict(cve="CVE-2020-28493", vendor="Pallets", product="Jinja2", installed="2.11.2", fixed="2.11.3",
         affected="up to 2.11.2", cvss=5.3, epss=0.01, kev=False, kev_due=None, ransomware=False,
         published="2021-02-01", application="fraud-detection-engine 4.0.0", app_criticality=4, exposure="Internal",
         match="purl", version_check="affected", status="Risk accepted", owner="Team Betrugserkennung",
         purl="pkg:pypi/Jinja2@2.11.2", sources=["NVD"],
         description="The urlize filter is vulnerable to ReDoS with crafted input.",
         evaluation="Templates are static and the urlize filter is not used. Accepted until the next Flask upgrade.",
         recommendation="Upgrade to 2.11.3 or later together with Flask and Werkzeug.",
         references=["https://nvd.nist.gov/vuln/detail/CVE-2020-28493"]),
    dict(cve="CVE-2021-23337", vendor="Lodash", product="lodash", installed="4.17.20", fixed="4.17.21",
         affected="up to 4.17.20", cvss=7.2, epss=0.40, kev=False, kev_due=None, ransomware=False,
         published="2021-02-15", application="online-banking-portal 5.2.0", app_criticality=4, exposure="Internet",
         match="purl", version_check="affected", status="New", owner="Team Online-Banking",
         purl="pkg:npm/lodash@4.17.20", sources=["NVD", "GitHub Advisories"],
         description="Command injection through the template function when an attacker controls the template options.",
         evaluation="The portal is internet-facing. Exploitation requires an authenticated or controlled input to reach _.template.",
         recommendation="Upgrade to 4.17.21 or later. Check where _.template is used.",
         references=["https://nvd.nist.gov/vuln/detail/CVE-2021-23337"]),
    dict(cve="CVE-2021-3749", vendor="Axios", product="axios", installed="0.21.1", fixed="0.21.2",
         affected="up to 0.21.1", cvss=7.5, epss=0.05, kev=False, kev_due=None, ransomware=False,
         published="2021-08-31", application="online-banking-portal 5.2.0", app_criticality=4, exposure="Internet",
         match="purl", version_check="affected", status="Change planned", owner="Team Online-Banking",
         purl="pkg:npm/axios@0.21.1", sources=["NVD", "GitHub Advisories"],
         description="Inefficient regular expression in the trim function allows denial of service.",
         evaluation="Impact is limited to slow request handling. Axios is mainly used in the browser here.",
         recommendation="Upgrade to 0.21.2 or later, preferably to the current major version.",
         references=["https://nvd.nist.gov/vuln/detail/CVE-2021-3749"]),
    dict(cve="CVE-2022-23529", vendor="Auth0", product="jsonwebtoken", installed="8.5.1", fixed="9.0.0",
         affected="up to 8.5.1", cvss=7.6, epss=0.03, kev=False, kev_due=None, ransomware=False,
         published="2022-12-21", application="online-banking-portal 5.2.0", app_criticality=4, exposure="Internet",
         match="cpe", version_check="affected", status="In review", owner="Team Online-Banking",
         purl="pkg:npm/jsonwebtoken@8.5.1", sources=["NVD", "GitHub Advisories"],
         description="Passing a malicious object as the secret or key to verify() can lead to remote code execution.",
         evaluation="Requires an attacker to control the key argument, which is unlikely if keys come from configuration. "
                    "Needs a code review of all verify() calls.",
         recommendation="Upgrade to 9.0.0 or later and review the verify() call sites.",
         references=["https://nvd.nist.gov/vuln/detail/CVE-2022-23529"]),
    dict(cve="CVE-2020-7598", vendor="minimist", product="minimist", installed="1.2.5", fixed="1.2.3",
         affected="up to 1.2.2", cvss=5.6, epss=0.01, kev=False, kev_due=None, ransomware=False,
         published="2020-03-11", application="online-banking-portal 5.2.0", app_criticality=4, exposure="Internet",
         match="name", version_check="not_affected", status="False positive", owner="Team Online-Banking",
         purl="pkg:npm/minimist@1.2.5", sources=["NVD"],
         description="Prototype pollution through crafted command line arguments.",
         evaluation="Matched by name only. The installed version 1.2.5 is newer than the fixed version 1.2.3, so it is not affected.",
         recommendation="No action. Keep the version at 1.2.3 or later.",
         references=["https://nvd.nist.gov/vuln/detail/CVE-2020-7598"]),
]
# fmt: on


# Sibling libraries that must be patched together with the main component (same version line)
ALSO_PATCH = {
    ("CVE-2021-44228", "core-banking-suite 12.4.1"): ["org.apache.logging.log4j:log4j-api 2.14.1 → 2.17.1"],
    ("CVE-2021-44228", "sepa-payment-engine 7.1.3"): ["org.apache.logging.log4j:log4j-api 2.14.1 → 2.17.1"],
    ("CVE-2022-22965", "core-banking-suite 12.4.1"): [
        "org.springframework:spring-core 5.3.17 → 5.3.18",
        "org.springframework:spring-jcl 5.3.17 → 5.3.18",
        "org.springframework:spring-web 5.3.17 → 5.3.18",
    ],
}


def component_id(purl):
    """'pkg:maven/org.yaml/snakeyaml@1.30' -> 'org.yaml:snakeyaml'; 'pkg:npm/lodash@4.17.20' -> 'lodash'."""
    path = purl.split(":", 1)[1].split("@")[0].split("/", 1)[1]
    return path.replace("/", ":")


def severity(cvss):
    return "CRITICAL" if cvss >= 9 else "HIGH" if cvss >= 7 else "MEDIUM" if cvss >= 4 else "LOW"


def score_parts(issue):
    """Explainable priority score, 0 to 95 (see plan: exploitation + severity + exposure + criticality) x confidence."""
    if issue["kev"]:
        exploitation = 40 + (5 if issue["ransomware"] else 0)
    else:
        e = issue["epss"]
        exploitation = 25 if e >= 0.5 else 15 if e >= 0.1 else 5 if e >= 0.01 else 0
    sev = min(issue["cvss"] * 1.5, 15)
    exposure = EXPOSURE_POINTS[issue["exposure"]]
    criticality = issue["app_criticality"] / 5 * 20
    confidence = 0.0 if issue["version_check"] == "not_affected" else CONFIDENCE[issue["match"]]
    total = round((exploitation + sev + exposure + criticality) * confidence)
    return {"Exploitation": exploitation, "Severity": round(sev, 1), "Exposure": exposure,
            "Application criticality": round(criticality, 1), "Match confidence": confidence, "Total": total}


def prepared():
    rows = []
    for i in ISSUES:
        row = dict(i)
        row["severity"] = severity(i["cvss"])
        row["score"] = score_parts(i)["Total"]
        row["component"] = component_id(i["purl"])
        row["also_patch"] = ALSO_PATCH.get((i["cve"], i["application"]), [])
        row["overdue"] = bool(i["kev_due"]) and i["status"] not in CLOSED and date.fromisoformat(i["kev_due"]) < date.today()
        rows.append(row)
    return rows


SORTS = {
    "Priority score": lambda r: r["score"],
    "CVSS": lambda r: r["cvss"],
    "EPSS": lambda r: r["epss"],
    "Severity": lambda r: (SEVERITY_ORDER[r["severity"]], r["cvss"]),
    "Published": lambda r: r["published"],
    "KEV due date": lambda r: r["kev_due"] or "9999-12-31",
    "Vendor": lambda r: r["vendor"].lower(),
}


def filter_and_sort(rows, query="", severities=(), statuses=(), applications=(), vendors=(),
                    exposures=(), kev_only=False, hide_closed=False, sort_by="Priority score", ascending=False):
    q = query.strip().lower()
    out = []
    for r in rows:
        if q and q not in " ".join(str(r[k]) for k in ("cve", "vendor", "product", "description", "application", "purl")).lower():
            continue
        if severities and r["severity"] not in severities:
            continue
        if statuses and r["status"] not in statuses:
            continue
        if applications and r["application"] not in applications:
            continue
        if vendors and r["vendor"] not in vendors:
            continue
        if exposures and r["exposure"] not in exposures:
            continue
        if kev_only and not r["kev"]:
            continue
        if hide_closed and r["status"] in CLOSED:
            continue
        out.append(r)
    return sorted(out, key=SORTS[sort_by], reverse=not ascending)


def render_card(r):
    parts = score_parts(r)
    with st.container(border=True):
        head, score = st.columns([5, 1])
        badges = [f":{SEVERITY_COLOR[r['severity']]}-badge[{r['severity']}]"]
        if r["kev"]:
            badges.append(":red-badge[CISA KEV]")
        if r["ransomware"]:
            badges.append(":red-badge[Ransomware]")
        if r["overdue"]:
            badges.append(":orange-badge[KEV due date passed]")
        badges.append(f":{STATUS_COLOR[r['status']]}-badge[{r['status']}]")
        head.markdown(" ".join(badges))
        head.markdown(f"#### {r['vendor']} {r['product']}")
        head.markdown(f"[{r['cve']}](https://nvd.nist.gov/vuln/detail/{r['cve']}) · "
                      f"{r['application']} · published {r['published']}")
        score.metric("Priority", f"{r['score']} / 95", help="Exploitation + severity + exposure + application criticality, multiplied by match confidence.")

        left, arrow, right = st.columns([5, 1, 5], vertical_alignment="center")
        if r["version_check"] == "not_affected":
            st.success(f"**Not affected:** {r['component']} {r['installed']} in {r['application']} is newer than "
                       f"the fixed version {r['fixed']}. **No patch required.**")
        else:
            left.error(f"**Affected software**  \n"
                       f"Application: **{r['application']}**  \n"
                       f"Component: **{r['component']} {r['installed']}**  \n"
                       f"Vulnerable range: {r['affected']}")
            arrow.markdown("<h2 style='text-align:center'>➜</h2>", unsafe_allow_html=True)
            also = "".join(f"  \n+ {x}" for x in r["also_patch"])
            right.success(f"**Software to patch**  \n"
                          f"Upgrade **{r['component']}** from {r['installed']} to **{r['fixed']}** or later"
                          f"{also}  \n"
                          f"Then rebuild and redeploy **{r['application']}**.")

        m1, m2, m3, m4, m5 = st.columns(5)
        m1.metric("Installed version", r["installed"])
        m2.metric("Fixed in", r["fixed"])
        m3.metric("CVSS", r["cvss"])
        m4.metric("EPSS", f"{r['epss']:.0%}", help="Probability of exploitation in the next 30 days.")
        m5.metric("KEV due date", r["kev_due"] or "-")

        st.markdown(f"**Description**  \n{r['description']}")
        st.markdown(
            f"**Evaluation**  \n{r['evaluation']}  \n"
            f"Exposure: **{r['exposure']}** · Application criticality: **{r['app_criticality']}/5** · "
            f"Match: **{CONFIDENCE_TEXT[r['match']]}** · Version check: **{r['version_check'].replace('_', ' ')}**"
        )
        st.info(f"**Recommended action:** {r['recommendation']}")
        st.caption(f"Owner: {r['owner']} · Component: {r['purl']} · Affected range: {r['affected']} · "
                   f"Sources: {', '.join(r['sources'])}")
        with st.expander("Score breakdown and references"):
            st.dataframe(pd.DataFrame([parts]).T.rename(columns={0: "Value"}), width="stretch")
            for link in r["references"]:
                st.markdown(f"- {link}")


def render_issues():
    rows = prepared()
    st.warning("Mockup with sample data. CVE ids and KEV facts are real, but EPSS, status, owner, exposure "
               "and application criticality are made up.")

    with st.expander("Filter and sort", expanded=True):
        a, b, c = st.columns([2, 1, 1])
        query = a.text_input("Search", placeholder="CVE, vendor, product, application, description", key="iss_q")
        sort_by = b.selectbox("Sort by", list(SORTS), key="iss_sort")
        ascending = c.toggle("Ascending", value=False, key="iss_asc")
        d, e, f = st.columns(3)
        severities = d.multiselect("Criticality", list(SEVERITY_ORDER), key="iss_sev")
        statuses = e.multiselect("Status", list(STATUS_COLOR), key="iss_status")
        applications = f.multiselect("Application", sorted({r["application"] for r in rows}), key="iss_app")
        g, h, i = st.columns(3)
        vendors = g.multiselect("Vendor", sorted({r["vendor"] for r in rows}), key="iss_vendor")
        exposures = h.multiselect("Exposure", list(EXPOSURE_POINTS), key="iss_exp")
        kev_only = i.checkbox("Only CISA KEV", key="iss_kev")
        hide_closed = i.checkbox("Hide risk accepted and false positives", key="iss_hide")

    shown = filter_and_sort(rows, query, severities, statuses, applications, vendors, exposures,
                            kev_only, hide_closed, sort_by, ascending)
    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Shown", f"{len(shown)} / {len(rows)}")
    k2.metric("Critical", sum(r["severity"] == "CRITICAL" for r in shown))
    k3.metric("In CISA KEV", sum(r["kev"] for r in shown))
    k4.metric("Open (not closed)", sum(r["status"] not in CLOSED for r in shown))

    if not shown:
        st.info("No issues match the current filters.")
    for r in shown:
        render_card(r)
