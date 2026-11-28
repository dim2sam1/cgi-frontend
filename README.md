# CGI Frontend

Streamlit UI with three tabs: Issues, Softwares, Sources.

- **Softwares:** loads `GET /sboms` from the SBOM API and shows one row per application
  (supplier, author, component count, ecosystems, licenses, timestamps), plus a filterable component list.
- **Sources:** catalogue of security-issue sources (CISA KEV, NVD, GitHub Advisories, EUVD, CERT-Bund, CIRCL) and the live CISA KEV catalogue with filter.
- **Issues:** security findings from `GET /security-report` (latest report: executive summary, finding cards with search, filters and sorting).

## Run
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```
The API base URL defaults to `https://cgi-s3-client.onrender.com`. Override it with `SBOM_API_URL`.
# cgi-frontend
