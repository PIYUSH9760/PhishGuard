"""
Feature Extraction for URL Phishing Detection
Extracts meaningful features from URLs for classification
"""

import re
import math
from urllib.parse import urlparse


def extract_features(url: str) -> dict:
    """
    Extract comprehensive features from a URL.
    Returns a dictionary of features.
    """
    features = {}
    
    try:
        parsed = urlparse(url if url.startswith('http') else 'http://' + url)
    except Exception:
        parsed = None

    # ── 1. Basic Length Features ──────────────────────────────────────────────
    features['url_length'] = len(url)
    features['domain_length'] = len(parsed.netloc) if parsed else 0
    features['path_length'] = len(parsed.path) if parsed else 0

    # ── 2. HTTPS / Protocol ───────────────────────────────────────────────────
    features['is_https'] = 1 if url.lower().startswith('https://') else 0
    features['is_http'] = 1 if url.lower().startswith('http://') else 0

    # ── 3. Special Characters ─────────────────────────────────────────────────
    features['num_dots'] = url.count('.')
    features['num_hyphens'] = url.count('-')
    features['num_underscores'] = url.count('_')
    features['num_slashes'] = url.count('/')
    features['num_question_marks'] = url.count('?')
    features['num_equals'] = url.count('=')
    features['num_ampersands'] = url.count('&')
    features['num_at_signs'] = url.count('@')
    features['num_exclamations'] = url.count('!')
    features['num_percent'] = url.count('%')
    features['num_plus'] = url.count('+')
    features['num_hash'] = url.count('#')
    features['total_special_chars'] = sum([
        features['num_hyphens'], features['num_underscores'],
        features['num_question_marks'], features['num_equals'],
        features['num_ampersands'], features['num_at_signs'],
        features['num_exclamations'], features['num_percent'],
        features['num_plus'], features['num_hash']
    ])

    # ── 4. Digit / Letter Ratio ───────────────────────────────────────────────
    digits = sum(c.isdigit() for c in url)
    letters = sum(c.isalpha() for c in url)
    features['num_digits'] = digits
    features['digit_ratio'] = digits / max(len(url), 1)
    features['letter_ratio'] = letters / max(len(url), 1)

    # ── 5. Suspicious TLDs ────────────────────────────────────────────────────
    suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.pw',
                       '.top', '.click', '.link', '.ru', '.cn', '.co.cc']
    domain = parsed.netloc.lower() if parsed else url.lower()
    features['suspicious_tld'] = 1 if any(domain.endswith(tld) for tld in suspicious_tlds) else 0

    # ── 6. IP Address in URL ──────────────────────────────────────────────────
    ip_pattern = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
    features['has_ip_address'] = 1 if ip_pattern.search(url) else 0

    # ── 7. URL Shorteners ─────────────────────────────────────────────────────
    shorteners = ['bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly',
                  'short.link', 'tiny.cc', 'is.gd', 'buff.ly', 'rb.gy']
    features['is_shortened'] = 1 if any(s in url.lower() for s in shorteners) else 0

    # ── 8. Brand Names in Suspicious Context ─────────────────────────────────
    trusted_brands = ['paypal', 'google', 'facebook', 'amazon', 'apple',
                      'microsoft', 'netflix', 'instagram', 'twitter', 'linkedin',
                      'chase', 'wellsfargo', 'bankofamerica', 'ebay', 'dropbox']
    domain_only = parsed.netloc.lower() if parsed else ''
    # Brand mentioned outside its real domain = suspicious
    brand_in_domain = 0
    for brand in trusted_brands:
        if brand in domain_only and not domain_only.endswith(f'{brand}.com'):
            brand_in_domain += 1
    features['brand_in_suspicious_domain'] = brand_in_domain

    # ── 9. Subdomain Count ────────────────────────────────────────────────────
    domain_parts = domain_only.split('.')
    features['subdomain_count'] = max(0, len(domain_parts) - 2)

    # ── 10. Query Parameters ─────────────────────────────────────────────────
    query = parsed.query if parsed else ''
    features['num_query_params'] = len(query.split('&')) if query else 0
    
    # Sensitive params often used in phishing
    sensitive_params = ['token', 'verify', 'secure', 'account', 'login',
                        'password', 'pass', 'redirect', 'suspended']
    features['has_sensitive_params'] = 1 if any(p in query.lower() for p in sensitive_params) else 0

    # ── 11. Entropy (randomness of URL) ───────────────────────────────────────
    def shannon_entropy(s):
        if not s:
            return 0
        freq = {}
        for c in s:
            freq[c] = freq.get(c, 0) + 1
        entropy = 0
        for count in freq.values():
            p = count / len(s)
            entropy -= p * math.log2(p)
        return entropy
    
    features['url_entropy'] = round(shannon_entropy(url), 4)

    # ── 12. Homograph / Typosquat Indicators ─────────────────────────────────
    # Digits replacing letters (g00gle, 1nstagram)
    lookalike = re.findall(r'[0-9]', re.sub(r'https?://', '', domain_only))
    features['digit_substitution'] = len(lookalike)

    # ── 13. Double Slash in Path ──────────────────────────────────────────────
    features['has_double_slash'] = 1 if '//' in (parsed.path if parsed else '') else 0

    # ── 14. Redirect Pattern ──────────────────────────────────────────────────
    features['has_redirect'] = 1 if 'redirect' in url.lower() or 'url=' in url.lower() else 0

    return features


def features_to_list(url: str) -> list:
    """Convert feature dict to ordered list for ML model."""
    d = extract_features(url)
    return list(d.values())


def get_feature_names() -> list:
    """Return ordered feature names."""
    dummy = extract_features("https://example.com")
    return list(dummy.keys())


if __name__ == "__main__":
    test_urls = [
        "https://www.google.com/search?q=python",
        "http://paypal-secure-login.tk/account/verify?id=293847",
    ]
    for url in test_urls:
        f = extract_features(url)
        print(f"\nURL: {url}")
        for k, v in f.items():
            print(f"  {k}: {v}")
