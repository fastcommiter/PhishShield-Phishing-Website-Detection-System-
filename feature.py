import ipaddress
import re
import urllib.request
from bs4 import BeautifulSoup
import socket
import requests
from googlesearch import search
import whois
from datetime import date, datetime
import time
from dateutil.parser import parse as date_parse
from urllib.parse import urlparse


def get_registered_domain(hostname):
    """Return registrable domain (eTLD+1), preserving full hostname elsewhere."""
    hostname = (hostname or "").strip().lower().rstrip(".")
    if not hostname:
        return ""
    try:
        import tldextract
        # Avoid network fetch for the public suffix list; use bundled/cache data.
        extracted = tldextract.extract(hostname)
        registered = extracted.top_domain_under_public_suffix
        if registered:
            return registered
    except Exception:
        pass
    # Fallback for common single-label suffixes. Install tldextract for robust
    # handling of multi-label public suffixes such as co.uk and com.au.
    parts = hostname.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else hostname


class FeatureExtraction:
    features = []

    def __init__(self, url, collect_features=True):
        self.features = []
        self.url = url
        self.domain = ""
        self.whois_response = ""
        self.urlparse = ""
        self.response = ""
        self.soup = ""
        self.fetch_error = None

        try:
            self.response = requests.get(url, timeout=10)
            # FIX: was response.text (module) instead of self.response.text
            self.soup = BeautifulSoup(self.response.text, 'html.parser')
        except requests.RequestException as exc:
            self.fetch_error = str(exc)
        except Exception as exc:
            self.fetch_error = str(exc)

        try:
            self.urlparse = urlparse(url)
            self.domain = self.urlparse.netloc
        except:
            pass

        try:
            self.hostname = self.urlparse.hostname or ""
            self.registrable_domain = get_registered_domain(self.hostname)
            # WHOIS is queried against the registrable domain, not a subdomain
            # or host:port string. Feature logic continues using self.domain.
            self.whois_response = whois.whois(self.registrable_domain)
        except Exception:
            self.hostname = getattr(self.urlparse, "hostname", "") or ""
            self.registrable_domain = get_registered_domain(self.hostname)
            self.whois_response = None

        if collect_features:
            self.features.append(self.UsingIp())
            self.features.append(self.longUrl())
            self.features.append(self.shortUrl())
            self.features.append(self.symbol())
            self.features.append(self.redirecting())
            self.features.append(self.prefixSuffix())
            self.features.append(self.SubDomains())
            self.features.append(self.Hppts())
            self.features.append(self.DomainRegLen())
            self.features.append(self.Favicon())

            self.features.append(self.NonStdPort())
            self.features.append(self.HTTPSDomainURL())
            self.features.append(self.RequestURL())
            self.features.append(self.AnchorURL())
            self.features.append(self.LinksInScriptTags())
            self.features.append(self.ServerFormHandler())
            self.features.append(self.InfoEmail())
            self.features.append(self.AbnormalURL())
            self.features.append(self.WebsiteForwarding())
            self.features.append(self.StatusBarCust())

            self.features.append(self.DisableRightClick())
            self.features.append(self.UsingPopupWindow())
            self.features.append(self.IframeRedirection())
            self.features.append(self.AgeofDomain())
            self.features.append(self.DNSRecording())
            self.features.append(self.WebsiteTraffic())
            self.features.append(self.PageRank())
            self.features.append(self.GoogleIndex())
            self.features.append(self.LinksPointingToPage())
            self.features.append(self.StatsReport())
    # 1. UsingIp
    def UsingIp(self):
        try:
            ipaddress.ip_address(self.url)
            return -1
        except:
            return 1

    # 2. longUrl
    def longUrl(self):
        if len(self.url) < 54:
            return 1
        if len(self.url) >= 54 and len(self.url) <= 75:
            return 0
        return -1

    # 3. shortUrl
    def shortUrl(self):
        match = re.search(
            'bit\.ly|goo\.gl|shorte\.st|go2l\.ink|x\.co|ow\.ly|t\.co|tinyurl|tr\.im|is\.gd|cli\.gs|'
            'yfrog\.com|migre\.me|ff\.im|tiny\.cc|url4\.eu|twit\.ac|su\.pr|twurl\.nl|snipurl\.com|'
            'short\.to|BudURL\.com|ping\.fm|post\.ly|Just\.as|bkite\.com|snipr\.com|fic\.kr|loopt\.us|'
            'doiop\.com|short\.ie|kl\.am|wp\.me|rubyurl\.com|om\.ly|to\.ly|bit\.do|lnkd\.in|'
            'db\.tt|qr\.ae|adf\.ly|bitly\.com|cur\.lv|tinyurl\.com|ity\.im|'
            'q\.gs|po\.st|bc\.vc|twitthis\.com|u\.to|j\.mp|buzurl\.com|cutt\.us|u\.bb|yourls\.org|'
            'prettylinkpro\.com|scrnch\.me|filoops\.info|vzturl\.com|qr\.net|1url\.com|tweez\.me|v\.gd|link\.zip\.net',
            self.url)
        if match:
            return -1
        return 1

    # 4. Symbol@
    def symbol(self):
        if re.findall("@", self.url):
            return -1
        return 1

    # 5. Redirecting//
    def redirecting(self):
        if self.url.rfind('//') > 6:
            return -1
        return 1

    # 6. prefixSuffix
    def prefixSuffix(self):
        try:
            match = re.findall('\-', self.domain)
            if match:
                return -1
            return 1
        except:
            return -1

    # 7. SubDomains
    def SubDomains(self):
        dot_count = len(re.findall("\.", self.url))
        if dot_count == 1:
            return 1
        elif dot_count == 2:
            return 0
        return -1

    # 8. HTTPS
    def Hppts(self):
        try:
            https = self.urlparse.scheme
            if 'https' in https:
                return 1
            return -1
        except:
            return 1

    # 9. DomainRegLen
    def DomainRegLen(self):
        """Long registration period is a positive signal; missing WHOIS is unknown."""
        try:
            expiration = self._first_date(getattr(self.whois_response, "expiration_date", None))
            creation = self._first_date(getattr(self.whois_response, "creation_date", None))
            if not creation or not expiration:
                return 0
            months = (expiration.year - creation.year) * 12 + (expiration.month - creation.month)
            return 1 if months >= 12 else -1
        except Exception:
            return 0

    # 10. Favicon
    def Favicon(self):
        try:
            for head in self.soup.find_all('head'):
                for link in self.soup.find_all('link', href=True):
                    dots = [x.start(0) for x in re.finditer('\.', link['href'])]
                    if self.url in link['href'] or len(dots) == 1 or self.domain in link['href']:
                        return 1
            return -1
        except:
            return -1

    # 11. NonStdPort
    def NonStdPort(self):
        try:
            port = self.domain.split(":")
            if len(port) > 1:
                return -1
            return 1
        except:
            return -1

    # 12. HTTPSDomainURL
    def HTTPSDomainURL(self):
        try:
            if 'https' in self.domain:
                return -1
            return 1
        except:
            return -1

    # 13. RequestURL
    def RequestURL(self):
        try:
            i, success = 0, 0
            # FIX: was missing i, success initialization
            for img in self.soup.find_all('img', src=True):
                dots = [x.start(0) for x in re.finditer('\.', img['src'])]
                if self.url in img['src'] or self.domain in img['src'] or len(dots) == 1:
                    success += 1
                i += 1

            for audio in self.soup.find_all('audio', src=True):
                dots = [x.start(0) for x in re.finditer('\.', audio['src'])]
                if self.url in audio['src'] or self.domain in audio['src'] or len(dots) == 1:
                    success += 1
                i += 1

            for embed in self.soup.find_all('embed', src=True):
                dots = [x.start(0) for x in re.finditer('\.', embed['src'])]
                if self.url in embed['src'] or self.domain in embed['src'] or len(dots) == 1:
                    success += 1
                i += 1

            for iframe in self.soup.find_all('iframe', src=True):
                dots = [x.start(0) for x in re.finditer('\.', iframe['src'])]
                if self.url in iframe['src'] or self.domain in iframe['src'] or len(dots) == 1:
                    success += 1
                i += 1

            try:
                percentage = success / float(i) * 100
                if percentage < 22.0:
                    return 1
                elif percentage < 61.0:
                    return 0
                else:
                    return -1
            except:
                return 1
        except:
            return -1

    # 14. AnchorURL
    def AnchorURL(self):
        try:
            i, unsafe = 0, 0
            # FIX: was using module-level `url` instead of self.url
            for a in self.soup.find_all('a', href=True):
                if "#" in a['href'] or "javascript" in a['href'].lower() or "mailto" in a['href'].lower() or not (
                        self.url in a['href'] or self.domain in a['href']):
                    unsafe += 1
                i += 1

            try:
                percentage = unsafe / float(i) * 100
                if percentage < 31.0:
                    return 1
                elif percentage < 67.0:
                    return 0
                else:
                    return -1
            except:
                return -1
        except:
            return -1

    # 15. LinksInScriptTags
    def LinksInScriptTags(self):
        try:
            i, success = 0, 0

            for link in self.soup.find_all('link', href=True):
                dots = [x.start(0) for x in re.finditer('\.', link['href'])]
                if self.url in link['href'] or self.domain in link['href'] or len(dots) == 1:
                    success += 1
                i += 1

            for script in self.soup.find_all('script', src=True):
                dots = [x.start(0) for x in re.finditer('\.', script['src'])]
                if self.url in script['src'] or self.domain in script['src'] or len(dots) == 1:
                    success += 1
                i += 1

            try:
                percentage = success / float(i) * 100
                if percentage < 17.0:
                    return 1
                elif percentage < 81.0:
                    return 0
                else:
                    return -1
            except:
                return 0
        except:
            return -1

    # 16. ServerFormHandler
    def ServerFormHandler(self):
        try:
            if len(self.soup.find_all('form', action=True)) == 0:
                return 1
            else:
                for form in self.soup.find_all('form', action=True):
                    if form['action'] == "" or form['action'] == "about:blank":
                        return -1
                    elif self.url not in form['action'] and self.domain not in form['action']:
                        return 0
                    else:
                        return 1
        except:
            return -1

    # 17. InfoEmail
    def InfoEmail(self):
        try:
            # FIX: was self.soap (typo) and wrong regex pattern
            if re.findall(r"mailto:", self.response.text):
                return -1
            else:
                return 1
        except:
            return -1

    # 18. AbnormalURL
    def AbnormalURL(self):
        try:
            # FIX: original logic was wrong (comparing response.text to whois object)
            # Correct: check if hostname exists in URL
            if self.domain in self.url:
                return 1
            else:
                return -1
        except:
            return -1

    # 19. WebsiteForwarding
    def WebsiteForwarding(self):
        try:
            if len(self.response.history) <= 1:
                return 1
            elif len(self.response.history) <= 4:
                return 0
            else:
                return -1
        except:
            return -1

    # 20. StatusBarCust
    def StatusBarCust(self):
        try:
            if re.findall("<script>.+onmouseover.+</script>", self.response.text):
                return -1
            else:
                return 1
        except:
            return 1

    # 21. DisableRightClick
    def DisableRightClick(self):
        try:
            if re.findall(r"event.button ?== ?2", self.response.text):
                return -1
            else:
                return 1
        except:
            return 1

    # 22. UsingPopupWindow
    def UsingPopupWindow(self):
        try:
            if re.findall(r"alert\(", self.response.text):
                return -1
            else:
                return 1
        except:
            return 1

    # 23. IframeRedirection
    def IframeRedirection(self):
        try:
            if re.findall(r"<iframe|<frameBorder", self.response.text):
                return -1
            else:
                return 1
        except:
            return 1

    # 24. AgeofDomain
    def AgeofDomain(self):
        """A young domain is a warning; missing WHOIS data is unknown."""
        try:
            creation = self._first_date(getattr(self.whois_response, "creation_date", None))
            if not creation:
                return 0
            age_days = (date.today() - creation.date()).days
            return 1 if age_days >= 180 else -1
        except Exception:
            return 0

    # 25. DNSRecording
    def DNSRecording(self):
        """Check DNS resolution, not domain age."""
        try:
            host = self.urlparse.hostname if self.urlparse else None
            if not host:
                return -1
            socket.gethostbyname(host)
            return 1
        except Exception:
            return -1

    # 26. WebsiteTraffic
    def WebsiteTraffic(self):
        # Alexa's public ranking endpoint has been discontinued. No current
        # traffic provider is configured, so return neutral/unknown.
        return 0

    # 27. PageRank
    def PageRank(self):
        # The legacy third-party PageRank endpoint is not a reliable source.
        # Until a supported reputation API is configured, treat this as unknown.
        return 0

    # 28. GoogleIndex
    def GoogleIndex(self):
        try:
            site = search(self.url, 5)
            if site:
                return 1
            else:
                return -1
        except:
            return 1

    # 29. LinksPointingToPage
    def LinksPointingToPage(self):
        try:
            number_of_links = len(re.findall(r"<a href=", self.response.text))
            if number_of_links == 0:
                return 1
            elif number_of_links <= 2:
                return 0
            else:
                return -1
        except:
            return -1

    # 30. StatsReport
    def StatsReport(self):
        try:
            # FIX: was using module-level `url` instead of self.url
            url_match = re.search(
                'at\.ua|usa\.cc|baltazarpresentes\.com\.br|pe\.hu|esy\.es|hol\.es|sweddy\.com|myjino\.ru|96\.lt|ow\.ly',
                self.url)
            ip_address = socket.gethostbyname(self.domain)
            ip_match = re.search(
                '146\.112\.61\.108|213\.174\.157\.151|121\.50\.168\.88|192\.185\.217\.116|78\.46\.211\.158|181\.174\.165\.13|46\.242\.145\.103|121\.50\.168\.40|83\.125\.22\.219|46\.242\.145\.98|'
                '107\.151\.148\.44|107\.151\.148\.107|64\.70\.19\.203|199\.184\.144\.27|107\.151\.148\.108|107\.151\.148\.109|119\.28\.52\.61|54\.83\.43\.69|52\.69\.166\.231|216\.58\.192\.225|'
                '118\.184\.25\.86|67\.208\.74\.71|23\.253\.126\.58|104\.239\.157\.210|175\.126\.123\.219|141\.8\.224\.221|10\.10\.10\.10|43\.229\.108\.32|103\.232\.215\.140|69\.172\.201\.153|'
                '216\.218\.185\.162|54\.225\.104\.146|103\.243\.24\.98|199\.59\.243\.120|31\.170\.160\.61|213\.19\.128\.77|62\.113\.226\.131|208\.100\.26\.234|195\.16\.127\.102|195\.16\.127\.157|'
                '34\.196\.13\.28|103\.224\.212\.222|172\.217\.4\.225|54\.72\.9\.51|192\.64\.147\.141|198\.200\.56\.183|23\.253\.164\.103|52\.48\.191\.26|52\.214\.197\.72|87\.98\.255\.18|209\.99\.17\.27|'
                '216\.38\.62\.18|104\.130\.124\.96|47\.89\.58\.141|78\.46\.211\.158|54\.86\.225\.156|54\.82\.156\.19|37\.157\.192\.102|204\.11\.56\.48|110\.34\.231\.42',
                ip_address)
            if url_match:
                return -1
            elif ip_match:
                return -1
            return 1
        except:
            return 1

    def getFeaturesList(self):
        return self.features

    @staticmethod
    def _first_date(value):
        """WHOIS providers may return a datetime or a list of datetimes."""
        if isinstance(value, (list, tuple)):
            value = next((item for item in value if item), None)
        if isinstance(value, datetime):
            return value
        return None

    @staticmethod
    def _format_date(value):
        if not value:
            return "Not available from WHOIS"
        try:
            return value.strftime("%d %B %Y")
        except Exception:
            return str(value)

    def get_scan_details(self):
        """Return observed website/domain facts for the human-readable report."""
        parsed = urlparse(self.url)
        host = parsed.hostname or ""
        response = self.response
        soup = self.soup

        # Domain / DNS observations
        try:
            ip_address = socket.gethostbyname(host) if host else None
            dns_value = ip_address or "DNS lookup unavailable"
        except Exception:
            ip_address = None
            dns_value = "DNS lookup unavailable"

        # WHOIS dates
        whois_data = self.whois_response
        creation = self._first_date(getattr(whois_data, "creation_date", None))
        expiry = self._first_date(getattr(whois_data, "expiration_date", None))
        updated = self._first_date(getattr(whois_data, "updated_date", None))

        age_text = "Not available from WHOIS"
        if creation:
            try:
                created = creation.date() if isinstance(creation, datetime) else creation
                days = (date.today() - created).days
                if days >= 0:
                    years, remainder = divmod(days, 365)
                    months, _ = divmod(remainder, 30)
                    age_text = f"{years} years, {months} months ({days} days)"
                else:
                    age_text = "WHOIS creation date is in the future; verify the record"
            except Exception:
                pass

        if response is not None:
            try:
                final_url = response.url
            except Exception:
                final_url = self.url
            try:
                status = str(response.status_code)
            except Exception:
                status = "Not available"
            try:
                content_type = response.headers.get("Content-Type", "Not provided")
            except Exception:
                content_type = "Not provided"
            try:
                redirect_count = len(response.history)
            except Exception:
                redirect_count = "Not available"
            try:
                page_title = soup.title.get_text(" ", strip=True) if soup and soup.title else "No page title found"
            except Exception:
                page_title = "Not available"
            try:
                page_text_length = len(soup.get_text(" ", strip=True)) if soup else 0
            except Exception:
                page_text_length = "Not available"
            try:
                links = soup.find_all("a", href=True) if soup else []
                internal_links = 0
                external_links = 0
                for link in links:
                    href = link.get("href", "").strip()
                    target = urlparse(requests.compat.urljoin(final_url, href)).hostname
                    if not target or target.lower() == host.lower() or target.lower().endswith("." + host.lower()):
                        internal_links += 1
                    else:
                        external_links += 1
            except Exception:
                links, internal_links, external_links = [], "Not available", "Not available"
            try:
                forms = soup.find_all("form") if soup else []
                forms_count = len(forms)
                form_actions = [form.get("action") or "(same-page/default action)" for form in forms[:10]]
            except Exception:
                forms_count, form_actions = "Not available", []
            try:
                images_count = len(soup.find_all("img")) if soup else 0
                scripts_count = len(soup.find_all("script")) if soup else 0
                iframes_count = len(soup.find_all("iframe")) if soup else 0
                embeds_count = len(soup.find_all(["embed", "object"])) if soup else 0
            except Exception:
                images_count = scripts_count = iframes_count = embeds_count = "Not available"
            try:
                favicon_tags = soup.find_all("link", rel=re.compile("icon", re.I)) if soup else []
                favicon_value = ", ".join(tag.get("href", "") for tag in favicon_tags[:3]) or "No favicon link detected"
            except Exception:
                favicon_value = "Not available"
            try:
                server = response.headers.get("Server", "Not disclosed")
            except Exception:
                server = "Not disclosed"
        else:
            final_url = self.url
            status = content_type = redirect_count = page_title = "Website could not be fetched"
            page_text_length = internal_links = external_links = forms_count = "Not available"
            form_actions = []
            images_count = scripts_count = iframes_count = embeds_count = "Not available"
            favicon_value = server = "Not available"

        # Keep values factual; absence of WHOIS data is not treated as a fabricated age.
        return {
            "url": self.url,
            "domain": host or "Not available",
            "root_domain": getattr(self, "registrable_domain", "") or "Not available",
            "url_length": f"{len(self.url)} characters",
            "protocol": (parsed.scheme.upper() if parsed.scheme else "Not available"),
            "port": str(parsed.port) if parsed.port else "Default port",
            "dns_ip": dns_value,
            "dns_status": "Resolved" if ip_address else "Could not resolve",
            "domain_creation_date": self._format_date(creation),
            "domain_expiry_date": self._format_date(expiry),
            "domain_updated_date": self._format_date(updated),
            "domain_age": age_text,
            "domain_registrar": getattr(whois_data, "registrar", None) or "Not available from WHOIS",
            "name_servers": ", ".join(getattr(whois_data, "name_servers", []) or []) or "Not available from WHOIS",
            "final_url": final_url,
            "http_status": status,
            "content_type": content_type,
            "redirect_count": redirect_count,
            "page_title": page_title,
            "page_text_length": page_text_length,
            "internal_links": internal_links,
            "external_links": external_links,
            "forms_count": forms_count,
            "form_actions": form_actions,
            "images_count": images_count,
            "scripts_count": scripts_count,
            "iframes_count": iframes_count,
            "embeds_count": embeds_count,
            "favicon": favicon_value,
            "server": server,
            "https_used": parsed.scheme.lower() == "https",
            "fetch_error": getattr(self, "fetch_error", None) or ("No fetch error" if response is not None else "The host could not be reached"),
        }


    def get_feature_findings(self, features):
        """Explain suspicious feature flags with observable evidence where possible."""
        labels = [
            "IP Address in URL", "Long URL", "Short URL Service", "@ Symbol in URL",
            "Redirecting with //", "Prefix/Suffix with -", "Multi Subdomain",
            "SSL Certificate", "Domain Registration Length", "Favicon", "Port",
            "HTTPS in Domain", "Request URL", "Anchor URL", "Links in Tags",
            "SFH", "Email Submit", "Abnormal URL", "Redirect", "On Mouseover",
            "Right Click Disabled", "Popup Window", "Iframe", "Domain Age",
            "DNS Record", "Web Traffic", "Page Rank", "Google Index",
            "Links Pointing", "Statistical Report"
        ]
        parsed = urlparse(self.url)
        host = parsed.hostname or ""
        soup = self.soup
        findings = []

        # Pre-compute actual anchor evidence using the same criteria as AnchorURL().
        anchor_total = 0
        suspicious_anchors = []
        try:
            for anchor in (soup.find_all("a", href=True) if soup else []):
                href = anchor.get("href", "").strip()
                anchor_total += 1
                if ("#" in href or "javascript" in href.lower() or "mailto" in href.lower()
                        or not (self.url in href or host in href)):
                    suspicious_anchors.append(href or "(empty href)")
        except Exception:
            pass

        creation = self._first_date(getattr(self.whois_response, "creation_date", None))
        expiry = self._first_date(getattr(self.whois_response, "expiration_date", None))
        root = getattr(self, "registrable_domain", "") or host

        for index, value in enumerate(features):
            if index >= len(labels) or value != -1:
                continue
            name = labels[index]
            explanation = "This feature check returned a suspicious value."
            evidence = "No additional evidence was available for this check."

            if index == 5:
                explanation = "A hyphen was found in the hostname. Hyphens can be used in look-alike domains, but are not malicious by themselves."
                evidence = f"Hostname: {host}"
            elif index == 6:
                explanation = "The hostname contains multiple subdomain levels, which can make a look-alike address harder to recognize."
                evidence = f"Hostname: {host}"
            elif index == 8:
                explanation = "The WHOIS registration period appears shorter than 12 months."
                if creation and expiry:
                    months = (expiry.year - creation.year) * 12 + expiry.month - creation.month
                    evidence = f"WHOIS registration period: approximately {months} months."
                else:
                    explanation = "The model feature was flagged because registration dates could not be verified. Missing WHOIS data is not proof of a short registration."
                    evidence = "Creation/expiry date unavailable from WHOIS."
            elif index == 13:
                percentage = (len(suspicious_anchors) / anchor_total * 100) if anchor_total else 0
                explanation = "A high share of page anchors point to fragments, scripts, mail links, or destinations outside this website."
                evidence = f"{len(suspicious_anchors)} of {anchor_total} anchors matched the extractor's suspicious-anchor rule ({percentage:.1f}%)."
                if suspicious_anchors:
                    evidence += " Examples: " + ", ".join(suspicious_anchors[:3])
                elif not soup:
                    evidence = "The page could not be fetched, so anchor destinations could not be inspected."
            elif index == 23:
                if creation:
                    age_days = (date.today() - creation.date()).days
                    explanation = "The WHOIS creation date indicates a recently registered domain (less than 180 days old)."
                    evidence = f"WHOIS creation date: {creation.strftime('%d %B %Y')}; estimated age: {max(age_days, 0)} days."
                else:
                    explanation = "The extractor could not verify the domain creation date. Missing WHOIS data is not proof that the domain is new."
                    evidence = "Creation date unavailable from WHOIS."
            elif index == 24:
                explanation = "The hostname did not resolve to an IP address during the DNS lookup."
                evidence = f"DNS lookup failed for: {host}. The website may be inactive, mistyped, blocked, or temporarily unavailable."
            elif index == 25:
                explanation = "No reliable current traffic-rank result is available from the legacy traffic provider."
                evidence = "Traffic ranking is unknown; this should not be interpreted as proof of phishing."
            elif index == 26:
                explanation = "No reliable PageRank result is available from the legacy third-party endpoint."
                evidence = "PageRank is unknown; this should not be interpreted as proof of phishing."
            elif index == 7:
                explanation = "The URL did not use HTTPS or the SSL-related check failed."
                evidence = f"URL scheme: {parsed.scheme or 'not specified'}."
            elif index == 0:
                explanation = "The hostname is an IP address rather than a conventional domain name."
                evidence = f"Hostname: {host}"
            elif index == 1:
                explanation = "The URL length exceeded the extractor's safe-length threshold."
                evidence = f"URL length: {len(self.url)} characters."
            elif index == 2:
                explanation = "The URL matches a known URL-shortening service pattern."
                evidence = f"Hostname: {host}"
            elif index == 3:
                explanation = "The URL contains an @ symbol, which can obscure the destination in some URL formats."
                evidence = f"URL: {self.url}"
            elif index == 4:
                explanation = "The URL contains an additional // sequence that may be used to disguise the destination."
                evidence = f"URL: {self.url}"
            elif index == 9:
                explanation = "No same-site favicon reference was detected by the page parser."
                evidence = "Favicon link was absent or could not be inspected."
            elif index == 10:
                explanation = "The URL uses a non-standard port."
                evidence = f"Port: {parsed.port or 'not detected'}"
            elif index == 11:
                explanation = "The hostname itself contains an HTTPS-like string, which can be used to mislead visitors."
                evidence = f"Hostname: {host}"
            elif index == 12:
                explanation = "A high proportion of page resources may be loaded from outside the website."
                evidence = "Resource origin details are not available in this summary."
            elif index == 14:
                explanation = "A high proportion of script or link-tag resources may be external."
                evidence = "Script/link resource origin details are not available in this summary."
            elif index == 15:
                explanation = "A form action may submit data to a different domain or an invalid destination."
                evidence = "Inspect the form submission target before entering credentials."
            elif index == 16:
                explanation = "The page contains a mailto/email submission pattern."
                evidence = "Email-related submission pattern detected in page source."
            elif index == 17:
                explanation = "The hostname could not be matched consistently within the URL."
                evidence = f"Hostname: {host}"
            elif index == 18:
                explanation = "The page followed multiple redirects before reaching its final destination."
                try:
                    evidence = f"Redirect responses: {len(self.response.history)}."
                except Exception:
                    evidence = "Redirect chain could not be inspected."
            elif index == 19:
                explanation = "The page source contains an onmouseover status-bar manipulation pattern."
                evidence = "A matching onmouseover script pattern was detected."
            elif index == 20:
                explanation = "The page source contains code that may disable right-click."
                evidence = "A matching mouse-button event pattern was detected."
            elif index == 21:
                explanation = "The page source contains an alert/popup pattern."
                evidence = "A JavaScript alert() pattern was detected."
            elif index == 22:
                explanation = "The page contains an iframe/frame pattern. Iframes are common on legitimate sites too, so inspect their destinations."
                evidence = "An iframe/frame element was detected."
            elif index == 27:
                explanation = "The URL did not return a positive result from the search-index check."
                evidence = "Search indexing could not be confirmed."
            elif index == 28:
                explanation = "The page has very few inbound links according to the extractor's check."
                evidence = "The extractor found two or fewer anchor references."
            elif index == 29:
                explanation = "The URL or resolved IP matched a legacy suspicious-statistics pattern."
                evidence = f"Hostname/IP reputation pattern matched for {host}."

            findings.append({
                "name": name,
                "explanation": explanation,
                "evidence": evidence,
                "severity": "warning" if index in (8, 23, 25, 26) else "danger"
            })
        return findings

