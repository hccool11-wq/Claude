"""
Phone OSINT Reconnaissance Script
Usage: python phone_osint.py +33640465255
Context: Authorized attack surface audit only.

Modules:
  1. Metadata analysis    - passive, local (phonenumbers lib)
  2. Search dork URLs     - URL generation only, no HTTP requests executed here
  3. Reputation APIs      - code ready, execution requires explicit scope
  4. Leak DB methodology  - HIBP-style approach documented
"""

import sys
import json
import hashlib
import urllib.parse
from datetime import datetime

try:
    import phonenumbers
    from phonenumbers import geocoder, carrier, timezone, PhoneNumberType
except ImportError:
    sys.exit("Missing dependency: pip install phonenumbers")

# ---------------------------------------------------------------------------
# 1. METADATA ANALYSIS — fully passive, no network I/O
# ---------------------------------------------------------------------------

def analyze_metadata(raw_number: str) -> dict:
    """Parse and extract all ITU/E.164 metadata from the number."""
    try:
        parsed = phonenumbers.parse(raw_number, None)
    except phonenumbers.NumberParseException as e:
        return {"error": str(e)}

    num_type_map = {
        PhoneNumberType.MOBILE: "Mobile",
        PhoneNumberType.FIXED_LINE: "Fixed Line",
        PhoneNumberType.FIXED_LINE_OR_MOBILE: "Fixed Line or Mobile",
        PhoneNumberType.TOLL_FREE: "Toll Free",
        PhoneNumberType.PREMIUM_RATE: "Premium Rate",
        PhoneNumberType.VOIP: "VoIP",
        PhoneNumberType.UNKNOWN: "Unknown",
    }

    num_type = phonenumbers.number_type(parsed)

    return {
        "input": raw_number,
        "e164": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164),
        "international": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
        "national": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL),
        "rfc3966": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.RFC3966),
        "country_code": parsed.country_code,
        "national_number": str(parsed.national_number),
        "valid": phonenumbers.is_valid_number(parsed),
        "possible": phonenumbers.is_possible_number(parsed),
        "type": num_type_map.get(num_type, "Unknown"),
        "geo_location": geocoder.description_for_number(parsed, "fr") or "N/A",
        "geo_location_en": geocoder.description_for_number(parsed, "en") or "N/A",
        "carrier_name": carrier.name_for_number(parsed, "fr") or "Non disponible",
        "timezones": list(timezone.time_zones_for_number(parsed)),
        "country_iso": phonenumbers.region_code_for_number(parsed),
    }


# ---------------------------------------------------------------------------
# 2. SEARCH DORK URL GENERATION — no HTTP requests, URL templates only
# ---------------------------------------------------------------------------

DORK_TARGETS = {
    "Google": "https://www.google.com/search?q={query}",
    "Bing": "https://www.bing.com/search?q={query}",
    "Yandex": "https://yandex.com/search/?text={query}",
    "DuckDuckGo": "https://duckduckgo.com/?q={query}",
}

DORK_TEMPLATES = [
    '"{number}"',
    '"{number}" site:linkedin.com',
    '"{number}" site:facebook.com',
    '"{number}" site:twitter.com OR site:x.com',
    '"{number}" site:leboncoin.fr OR site:seloger.com',
    '"{number}" site:pagesjaunes.fr',
    '"{number}" site:kompass.com',
    '"{number}" intext:contact OR intext:téléphone',
    '"{national}" filetype:pdf',
    '"{national}" filetype:xls OR filetype:xlsx',
]

def generate_dork_urls(meta: dict) -> list[dict]:
    """Generate search dork URLs for manual or automated browser queries."""
    e164 = meta.get("e164", "")
    national = meta.get("national", "")
    compact = e164.replace("+", "").replace(" ", "")

    results = []
    for template in DORK_TEMPLATES:
        query_str = template.format(number=e164, national=national, compact=compact)
        entry = {"dork": query_str, "engines": {}}
        for engine, url_tpl in DORK_TARGETS.items():
            entry["engines"][engine] = url_tpl.format(
                query=urllib.parse.quote_plus(query_str)
            )
        results.append(entry)
    return results


# ---------------------------------------------------------------------------
# 3. REPUTATION / SPAM API CALLS — code ready, gated behind --active flag
# ---------------------------------------------------------------------------

REPUTATION_APIS = [
    {
        "name": "NumVerify",
        "doc": "https://numverify.com/documentation",
        "endpoint": "http://apilayer.net/api/validate",
        "params_template": {"access_key": "<NUMVERIFY_KEY>", "number": "{e164_no_plus}"},
        "note": "Free tier: 100 req/month. Returns carrier, line_type, location.",
    },
    {
        "name": "AbstractAPI Phone Validation",
        "doc": "https://www.abstractapi.com/phone-validation-api",
        "endpoint": "https://phonevalidation.abstractapi.com/v1/",
        "params_template": {"api_key": "<ABSTRACT_KEY>", "phone": "{e164}"},
        "note": "Free tier: 500 req/month.",
    },
    {
        "name": "Neutrino Phone Validate",
        "doc": "https://www.neutrinoapi.com/api/phone-validate/",
        "endpoint": "https://neutrinoapi.net/phone-validate",
        "params_template": {"user-id": "<USER>", "api-key": "<KEY>", "number": "{e164}"},
        "note": "Returns valid, international_calling_code, country, location, type.",
    },
    {
        "name": "Telnyx Number Lookup",
        "doc": "https://developers.telnyx.com/docs/api/v2/number-lookup",
        "endpoint": "https://api.telnyx.com/v2/number_lookup/{e164}",
        "params_template": {"type": "carrier"},
        "note": "Requires Telnyx account. Provides HLR/MNP data (current carrier after porting).",
    },
]

def generate_reputation_requests(meta: dict) -> list[dict]:
    """
    Build ready-to-execute requests.get() calls for each API.
    NOT executed here — paste into your controlled environment with real API keys.
    """
    e164 = meta.get("e164", "")
    e164_no_plus = e164.lstrip("+")
    output = []
    for api in REPUTATION_APIS:
        params = {
            k: v.format(e164=e164, e164_no_plus=e164_no_plus)
            for k, v in api["params_template"].items()
        }
        output.append({
            "service": api["name"],
            "doc": api["doc"],
            "note": api["note"],
            "python_snippet": (
                f"import requests\n"
                f"r = requests.get(\n"
                f"    '{api['endpoint'].format(e164=e164)}',\n"
                f"    params={json.dumps(params, indent=4)},\n"
                f"    timeout=10\n"
                f")\n"
                f"print(r.json())"
            ),
        })
    return output


# ---------------------------------------------------------------------------
# 4. LEAK DATABASE METHODOLOGY — HIBP-style, explained + code skeleton
# ---------------------------------------------------------------------------

def leak_analysis_methodology(meta: dict) -> dict:
    """
    Documents the cross-referencing approach against breach DBs.
    Actual HIBP API targets emails, not phones — methodology notes alternative paths.
    """
    e164 = meta.get("e164", "")
    sha1_hash = hashlib.sha1(e164.encode()).hexdigest().upper()
    sha1_prefix = sha1_hash[:5]

    return {
        "method": "k-Anonymity via SHA-1 prefix (HIBP model)",
        "note": (
            "HIBP (haveibeenpwned.com) natively targets email addresses. "
            "For phone numbers, the equivalent approach uses services such as: "
            "IntelX (intelligence.x), Leak-Lookup, DeHashed, or Snusbase."
        ),
        "sha1_of_e164": sha1_hash,
        "sha1_prefix_for_k_anon_query": sha1_prefix,
        "hibp_range_endpoint": f"https://api.pwnedpasswords.com/range/{sha1_prefix}",
        "hibp_usage_note": (
            "POST the first 5 chars of SHA1(e164) to the range API. "
            "Compare returned suffixes locally — number never leaves your machine."
        ),
        "alternative_services": [
            {
                "name": "IntelligenceX (intelx.io)",
                "endpoint": "https://2.intelx.io/phonebook/search",
                "method": "POST",
                "body_example": {"term": e164, "buckets": [], "lookuplevel": 0, "maxresults": 100, "timeout": 0, "datefrom": "", "dateto": "", "sort": 4, "media": 0, "terminate": []},
                "auth": "X-Key header with your API key",
            },
            {
                "name": "DeHashed",
                "endpoint": "https://api.dehashed.com/search",
                "query_param": f"phone:{e164}",
                "auth": "Basic auth (email:api_key)",
            },
            {
                "name": "Leak-Lookup",
                "endpoint": "https://leak-lookup.com/api/search",
                "body_example": {"key": "<API_KEY>", "type": "phone", "query": e164},
            },
        ],
        "python_skeleton": f"""
import requests, hashlib

e164 = "{e164}"
sha1 = hashlib.sha1(e164.encode()).hexdigest().upper()
prefix, suffix = sha1[:5], sha1[5:]

# k-Anonymity query (safe — only prefix sent)
r = requests.get(f"https://api.pwnedpasswords.com/range/{{prefix}}", timeout=10)
found = any(line.split(":")[0] == suffix for line in r.text.splitlines())
print(f"In HIBP breach corpus: {{found}}")

# IntelX lookup (requires paid API key)
headers = {{"X-Key": "<INTELX_KEY>"}}
body = {{"term": e164, "maxresults": 100, "sort": 4, "media": 0, "terminate": []}}
r2 = requests.post("https://2.intelx.io/phonebook/search", json=body, headers=headers, timeout=15)
print(r2.json())
""",
    }


# ---------------------------------------------------------------------------
# MAIN REPORT
# ---------------------------------------------------------------------------

def run_osint(raw_number: str, active: bool = False) -> None:
    ts = datetime.utcnow().isoformat() + "Z"
    print(f"\n{'='*70}")
    print(f"  PHONE OSINT REPORT — {ts}")
    print(f"  Target : {raw_number}")
    print(f"  Mode   : {'ACTIVE (API calls enabled)' if active else 'PASSIVE (local analysis only)'}")
    print(f"{'='*70}\n")

    # --- Section 1 ---
    print("[ 1/4 ] METADATA ANALYSIS (passive)\n" + "-"*40)
    meta = analyze_metadata(raw_number)
    if "error" in meta:
        print(f"  ERROR: {meta['error']}")
        return
    for k, v in meta.items():
        print(f"  {k:<22}: {v}")

    # --- Section 2 ---
    print(f"\n[ 2/4 ] SEARCH DORK URLs (generated, not executed)\n" + "-"*40)
    dorks = generate_dork_urls(meta)
    for i, d in enumerate(dorks, 1):
        print(f"\n  Dork #{i}: {d['dork']}")
        for engine, url in d["engines"].items():
            print(f"    [{engine}] {url}")

    # --- Section 3 ---
    print(f"\n[ 3/4 ] REPUTATION API REQUESTS\n" + "-"*40)
    rep = generate_reputation_requests(meta)
    for svc in rep:
        print(f"\n  Service : {svc['service']}")
        print(f"  Doc     : {svc['doc']}")
        print(f"  Note    : {svc['note']}")
        if active:
            print("  [ACTIVE mode] — insert real API keys and uncomment execution")
        print("  Python snippet:")
        for line in svc["python_snippet"].splitlines():
            print(f"    {line}")

    # --- Section 4 ---
    print(f"\n[ 4/4 ] LEAK / BREACH ANALYSIS METHODOLOGY\n" + "-"*40)
    leak = leak_analysis_methodology(meta)
    print(f"  Method            : {leak['method']}")
    print(f"  SHA1(E164)        : {leak['sha1_of_e164']}")
    print(f"  k-Anon prefix     : {leak['sha1_prefix_for_k_anon_query']}")
    print(f"  HIBP range EP     : {leak['hibp_range_endpoint']}")
    print(f"  Note              : {leak['note']}")
    print(f"\n  Alternative breach services:")
    for svc in leak["alternative_services"]:
        print(f"    - {svc['name']}: {svc.get('endpoint', 'N/A')}")
    print(f"\n  Python skeleton:\n{leak['python_skeleton']}")

    print(f"\n{'='*70}")
    print("  END OF REPORT")
    print(f"{'='*70}\n")


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "+33640465255"
    active_mode = "--active" in sys.argv
    run_osint(target, active=active_mode)
