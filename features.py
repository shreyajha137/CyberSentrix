"""URL preparation shared by training and the app, so both always match."""
import re

def normalize(url):
    url = url.strip().lower()
    url = re.sub(r'^https?://', '', url)
    url = re.sub(r'^www\.', '', url)
    return url.rstrip('/')
