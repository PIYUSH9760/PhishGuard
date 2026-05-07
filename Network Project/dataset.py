"""
Phishing URL Dataset Generator
Generates a realistic labeled dataset of safe and phishing URLs
"""

import pandas as pd
import random
import re

# Seed for reproducibility
random.seed(42)

SAFE_URLS = [
    "https://www.google.com/search?q=python",
    "https://github.com/scikit-learn/scikit-learn",
    "https://stackoverflow.com/questions/123456",
    "https://www.wikipedia.org/wiki/Machine_learning",
    "https://docs.python.org/3/library/re.html",
    "https://www.amazon.com/dp/B08N5WRWNW",
    "https://www.youtube.com/watch?v=dQw4w9WgXcQ",
    "https://mail.google.com/mail/u/0/",
    "https://www.linkedin.com/in/johndoe",
    "https://twitter.com/openai",
    "https://www.reddit.com/r/MachineLearning/",
    "https://medium.com/@author/article-title",
    "https://www.coursera.org/learn/machine-learning",
    "https://www.kaggle.com/competitions",
    "https://pytorch.org/docs/stable/index.html",
    "https://www.tensorflow.org/tutorials",
    "https://numpy.org/doc/stable/",
    "https://pandas.pydata.org/docs/",
    "https://flask.palletsprojects.com/en/2.0.x/",
    "https://www.microsoft.com/en-us/microsoft-365",
    "https://apple.com/iphone",
    "https://www.bbc.com/news/technology",
    "https://www.nytimes.com/section/technology",
    "https://www.theguardian.com/technology",
    "https://en.wikipedia.org/wiki/Phishing",
    "https://www.cloudflare.com/learning/security/",
    "https://developer.mozilla.org/en-US/docs/Web",
    "https://www.w3schools.com/python/",
    "https://realpython.com/python-requests/",
    "https://pypi.org/project/requests/",
    "https://www.netflix.com/browse",
    "https://spotify.com/premium",
    "https://www.airbnb.com/rooms/12345",
    "https://www.booking.com/hotel/gb/london.html",
    "https://www.expedia.com/flights",
    "https://www.paypal.com/us/home",
    "https://stripe.com/docs",
    "https://aws.amazon.com/s3/",
    "https://cloud.google.com/storage",
    "https://azure.microsoft.com/en-us/services/",
    "https://www.ibm.com/cloud/watson",
    "https://www.oracle.com/database/",
    "https://www.salesforce.com/crm/",
    "https://slack.com/intl/en-us/",
    "https://zoom.us/pricing",
    "https://trello.com/b/boards",
    "https://notion.so/templates",
    "https://www.figma.com/design",
    "https://dribbble.com/shots/popular",
    "https://behance.net/gallery",
]

PHISHING_URLS = [
    "http://paypal-secure-login.tk/account/verify?id=293847",
    "http://g00gle-account-verify.ml/signin?redirect=accounts",
    "http://amazon-prize-winner.xyz/claim?ref=abc123&token=xyz",
    "http://192.168.1.1/facebook-login/index.php?redirect=home",
    "http://secure-bankofamerica.ru/login?user=admin&pass=",
    "http://apple-id-suspended.tk/unlock?account=victim@email.com",
    "http://paypal.login-secure.ml/update-billing",
    "http://netflíx-account.com/billing/update?token=zx293",
    "http://microsoftsupport-alert.gq/virus-detected/fix",
    "http://bit.ly/3xK9mP?redirect=gmail-phish.tk",
    "http://facebo0k-login.ml/index.php?ref=notification",
    "http://secure.paypa1.com.phishingsite.ru/webscr",
    "http://amazon-security-alert.xyz/account/suspended",
    "http://chase-bank-secure.ml/personal/signin",
    "http://verify-dropbox-account.tk/login?forced=true",
    "http://steamcommunity.com.gift-free.ml/trade",
    "http://icloud-find-my-device.xyz/login?device=iphone",
    "http://wellsfargo.account-alert.gq/secure/update",
    "http://support-apple-id.ml/billing?id=victim123",
    "http://instagram-verify-account.tk/?token=abc&ref=photo",
    "http://dhl-parcel-delivery.ml/track?id=283746&update=address",
    "http://fedex-shipment-notification.gq/update-delivery",
    "http://tax-refund-irs-gov.tk/claim?ssn=&amount=1200",
    "http://covid-vaccine-registration.ml/register?priority=1",
    "http://prize-winner-selection.xyz/claim?sweepstake=winner",
    "http://update-your-netflix-payment.tk/billing",
    "http://spotify-premium-free.ml/offer?months=12",
    "http://linkedin-account-restricted.gq/verify?id=user",
    "http://twitter-verify-account.tk/login?force=true",
    "http://outlook-microsoft-login.ml/owa/auth/",
    "http://zoom-security-update.xyz/download?patch=critical",
    "http://docusign-document-waiting.tk/sign?ref=contract",
    "http://adobe-license-expired.ml/renew?product=cc",
    "http://norton-antivirus-expired.gq/renew?discount=80",
    "http://mcafee-subscription-alert.tk/reactivate",
    "http://1nstagram-login-verify.ml/checkpoint/",
    "http://snapchat-account-verify.xyz/login?suspended=true",
    "http://tiktok-creator-fund.tk/apply?username=victim",
    "http://discord-nitro-free.ml/gift?code=FREEBOOST",
    "http://roblox-free-robux.gq/generator?amount=10000",
    "http://minecraft-account-migration.tk/migrate?deadline=today",
    "http://steam-free-game.ml/redeem?appid=730&promo=free",
    "http://epic-games-free-vbucks.xyz/fortnite/claim",
    "http://coinbase-wallet-verify.tk/secure/login?2fa=bypass",
    "http://binance-security-alert.ml/verify?wallet=0x123",
    "http://crypto-airdrop-claim.gq/wallet?token=ETH&amount=50",
    "http://bank-alert-suspicious-login.tk/verify?otp=&account=",
    "http://irs-tax-refund-2024.ml/claim?filing=pending",
    "http://social-security-suspended.gq/reinstate?ssn=",
    "http://customs-package-fee-pending.tk/pay?shipment=123456",
]

def generate_dataset(n_safe=200, n_phishing=200):
    """Generate expanded dataset by augmenting base URLs"""
    data = []
    
    # Generate safe URLs
    safe_domains = [
        "google.com", "github.com", "stackoverflow.com", "wikipedia.org",
        "microsoft.com", "apple.com", "amazon.com", "facebook.com",
        "twitter.com", "linkedin.com", "youtube.com", "reddit.com",
        "netflix.com", "spotify.com", "dropbox.com", "slack.com",
        "zoom.us", "adobe.com", "salesforce.com", "shopify.com"
    ]
    
    safe_paths = [
        "/", "/about", "/login", "/dashboard", "/account/settings",
        "/products/details", "/blog/post-title", "/support/help",
        "/docs/api/v2", "/search?q=query", "/news/latest"
    ]
    
    for url in SAFE_URLS:
        data.append({"url": url, "label": 0})
    
    while len([d for d in data if d["label"] == 0]) < n_safe:
        domain = random.choice(safe_domains)
        path = random.choice(safe_paths)
        url = f"https://www.{domain}{path}"
        data.append({"url": url, "label": 0})
    
    # Generate phishing URLs
    for url in PHISHING_URLS:
        data.append({"url": url, "label": 1})
    
    phishing_domains_templates = [
        "paypal-secure-{}.tk", "amazon-verify-{}.ml", "google-account-{}.gq",
        "facebook-security-{}.xyz", "apple-id-{}.tk", "microsoft-alert-{}.ml",
        "bank-secure-login-{}.tk", "netflix-billing-{}.ml", "ebay-seller-{}.gq"
    ]
    
    phishing_paths = [
        "/login?verify=true&token={}", "/account/suspended?id={}",
        "/secure/update?session={}", "/billing/failed?ref={}",
        "/verify?code={}&redirect=home", "/reset?uid={}&force=true"
    ]
    
    while len([d for d in data if d["label"] == 1]) < n_phishing:
        template = random.choice(phishing_domains_templates)
        domain = template.format(random.randint(100, 9999))
        path = random.choice(phishing_paths).format(
            ''.join(random.choices('abcdefghijklmnopqrstuvwxyz0123456789', k=12))
        )
        url = f"http://{domain}{path}"
        data.append({"url": url, "label": 1})
    
    df = pd.DataFrame(data[:n_safe + n_phishing])
    df = df.sample(frac=1, random_state=42).reset_index(drop=True)
    return df

if __name__ == "__main__":
    df = generate_dataset()
    df.to_csv("urls_dataset.csv", index=False)
    print(f"Dataset created: {len(df)} URLs ({df['label'].value_counts()[0]} safe, {df['label'].value_counts()[1]} phishing)")
    print(df.head(10))
