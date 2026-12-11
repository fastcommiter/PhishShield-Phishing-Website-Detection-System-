
import re
import whois
from datetime import datetime, timezone
from urllib.parse import urlparse


def analyze_domain(url):

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)
    hostname = parsed.hostname or ""

    parts = hostname.split(".")

    # Basic domain extraction
    domain = ".".join(parts[-2:]) if len(parts) >= 2 else hostname

    subdomain = ".".join(parts[:-2]) if len(parts) > 2 else ""

    # Extract URL extension
    extension = parts[-1] if parts else ""

    result = {
        "url": url,
        "protocol": parsed.scheme,
        "hostname": hostname,
        "domain": domain,
        "subdomain": subdomain,
        "extension": extension,

        "prefix": parsed.scheme + "://",
        "path": parsed.path,
        "path_suffix": parsed.path.split("/")[-1],
        "query": parsed.query,

        "url_length": len(url),
        "domain_length": len(hostname),
        "subdomain_count": max(0, len(parts) - 2),

        "digit_count": sum(c.isdigit() for c in url),
        "hyphen_count": url.count("-"),
        "dot_count": url.count("."),
        "special_character_count": len(
            re.findall(r"[^a-zA-Z0-9]", url)
        ),

        "has_https": parsed.scheme == "https",

        "registration_date": None,
        "expiration_date": None,
        "domain_age_days": None,
        "days_until_expiry": None,
        "registrar": None,
        "whois_status": "Unavailable"
    }

    # WHOIS analysis
    try:
        info = whois.whois(hostname)

        creation = info.creation_date
        expiry = info.expiration_date

        if isinstance(creation, list):
            creation = next(
                (d for d in creation if d), None
            )

        if isinstance(expiry, list):
            expiry = next(
                (d for d in expiry if d), None
            )

        now = datetime.now(timezone.utc)

        def aware_date(value):
            if value and value.tzinfo is None:
                return value.replace(tzinfo=timezone.utc)
            return value

        creation = aware_date(creation)
        expiry = aware_date(expiry)

        if creation:
            result["registration_date"] = creation.isoformat()
            result["domain_age_days"] = (
                now - creation
            ).days

        if expiry:
            result["expiration_date"] = expiry.isoformat()
            result["days_until_expiry"] = (
                expiry - now
            ).days

        result["registrar"] = info.registrar
        result["whois_status"] = "Available"

    except Exception as error:
        result["whois_error"] = str(error)

    return result
