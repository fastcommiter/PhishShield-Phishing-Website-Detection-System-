
from cache_db import (
    create_cache_table,
    get_cached_url,
    save_scanned_url
)

from scraper import scrape_website

def scan_url(url):

    # Step 1: Check SQLite cache
    cached = get_cached_url(url)

    if cached:
        print("Cache Hit!")
        return cached

    print("Cache Miss! Starting new scan...")

    # Step 2: Scrape website
    scraped = scrape_website(url)

    if scraped is None:
        return {"error": "Website could not be accessed"}

    # Step 3: Extract features
    # Connect your existing feature.py here
    # features = extract_features(url)

    # Step 4: Predict using your existing ML model
    # prediction = model.predict(features)

    # Step 5: Save the result in SQLite
    # save_scanned_url(...)

    # Step 6: Return prediction
