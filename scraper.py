
import requests
from bs4 import BeautifulSoup

def scrape_website(url):

    headers = {
        "User-Agent": "Mozilla/5.0"
    }

    try:
        response = requests.get(
            url,
            headers=headers,
            timeout=8,
            allow_redirects=False
        )

        response.raise_for_status()

        soup = BeautifulSoup(
            response.text,
            "html.parser"
        )

        title = soup.title.string if soup.title else ""

        for tag in soup([
            "script", "style", "noscript"
        ]):
            tag.decompose()

        text = soup.get_text(
            separator=" ",
            strip=True
        )

        return {
            "title": title,
            "text": text,
            "status": response.status_code
        }

    except requests.RequestException:
        return None
