
import ssl
import socket
from datetime import datetime, timezone
from urllib.parse import urlparse


def analyze_ssl(url):

    parsed = urlparse(url)

    hostname = parsed.hostname

    result = {
        "hostname": hostname,
        "https": parsed.scheme == "https",
        "ssl_valid": False,
        "issuer": None,
        "subject": None,
        "valid_from": None,
        "valid_until": None,
        "days_remaining": None,
        "error": None
    }

    if parsed.scheme != "https" or not hostname:
        result["error"] = "HTTPS not available"
        return result

    try:

        context = ssl.create_default_context()

        with socket.create_connection(
            (hostname, 443),
            timeout=5
        ) as connection:

            with context.wrap_socket(
                connection,
                server_hostname=hostname
            ) as secure_socket:

                certificate = secure_socket.getpeercert()

        result["ssl_valid"] = True

        result["issuer"] = dict(
            item[0] for item in certificate["issuer"]
        )

        result["subject"] = dict(
            item[0] for item in certificate["subject"]
        )

        expiry = datetime.strptime(
            certificate["notAfter"],
            "%b %d %H:%M:%S %Y %Z"
        ).replace(tzinfo=timezone.utc)

        result["valid_until"] = expiry.isoformat()

        result["days_remaining"] = (
            expiry - datetime.now(timezone.utc)
        ).days

        result["valid_from"] = certificate["notBefore"]

    except Exception as error:

        result["error"] = str(error)

    return result
