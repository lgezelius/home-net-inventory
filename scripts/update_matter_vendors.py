"""Refresh app/data/matter_vendors.json from the CSA Distributed Compliance Ledger."""

import json
import pathlib
import urllib.parse
import urllib.request

API = "https://on.dcl.csa-iot.org/dcl/vendorinfo/vendors"
OUT = pathlib.Path(__file__).resolve().parent.parent / "app" / "data" / "matter_vendors.json"

vendors, key = [], None
while True:
    params = {"pagination.limit": "1000"}
    if key:
        params["pagination.key"] = key
    page = json.load(urllib.request.urlopen(f"{API}?{urllib.parse.urlencode(params)}", timeout=60))
    vendors += page.get("vendorInfo", [])
    key = (page.get("pagination") or {}).get("next_key")
    if not key:
        break

out = {str(v["vendorID"]): (v.get("vendorName") or v.get("companyLegalName") or "").strip() for v in vendors}
out = dict(sorted(out.items(), key=lambda kv: int(kv[0])))
OUT.write_text(json.dumps(out, indent=0, ensure_ascii=False) + "\n", encoding="utf-8")
print(f"{len(out)} vendors -> {OUT}")
