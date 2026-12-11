
import dns.resolver


def analyze_dns(domain):

    records = {}

    record_types = ["A", "AAAA", "MX", "NS", "CNAME"]

    for record_type in record_types:

        try:
            answers = dns.resolver.resolve(
                domain,
                record_type,
                lifetime=5
            )

            records[record_type] = [
                str(answer) for answer in answers
            ]

        except Exception:
            records[record_type] = []

    return {
        "domain": domain,
        "dns_records": records,
        "dns_resolved": bool(
            records["A"] or records["AAAA"]
        )
    }
