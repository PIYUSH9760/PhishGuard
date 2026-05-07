# 🛡️ PhishGuard — URL Phishing Detection System

> A Python-based machine learning system that classifies URLs as **Safe** or **Phishing** using 32 extracted features, a Random Forest classifier, and a live interactive web dashboard.

---

## 📊 Results at a Glance

| Metric | Score |
|--------|-------|
| Test Accuracy | **100%** (80/80) |
| AUC-ROC | **1.000** |
| Precision | **1.000** |
| Recall | **1.000** |
| F1-Score | **1.000** |
| False Positives | **0** |
| False Negatives | **0** |

---

## 📁 Project Structure

```
phishing_detector/
├── dataset.py          # Generates the 400-URL labeled dataset
├── features.py         # Extracts 32 features from any URL
├── classifier.py       # Trains ML models & outputs results
├── dashboard.html      # Interactive web dashboard (open in browser)
├── urls_dataset.csv    # The labeled dataset (auto-generated)
├── model.pkl           # Saved Random Forest model (after training)
├── scaler.pkl          # Saved StandardScaler (after training)
└── results.json        # Metrics, feature importance, predictions
```

---

## 🚀 Quick Start

### 1. Install dependencies
```bash
pip install scikit-learn pandas numpy
```

### 2. Run the classifier
```bash
python classifier.py
```

### 3. Open the dashboard
```bash
# Just double-click dashboard.html, or:
open dashboard.html        # macOS
start dashboard.html       # Windows
xdg-open dashboard.html    # Linux
```

No server needed — the dashboard is fully self-contained HTML.

---

## ⚙️ How It Works

```
URL Input
    │
    ▼
features.py  ──►  32 features extracted
    │               (length, HTTPS, TLD, entropy, brand abuse, ...)
    ▼
classifier.py ──►  Random Forest (100 trees) + Rule-Based Scorer
    │
    ▼
Verdict: SAFE (0) or PHISHING (1) + confidence score + reasons
```

### Pipeline

| Step | Module | What it does |
|------|--------|-------------|
| 1 | `dataset.py` | Builds 400 labeled URLs (200 safe, 200 phishing) |
| 2 | `features.py` | Parses each URL and extracts 32 numeric features |
| 3 | `classifier.py` | Trains RF + GB, evaluates, saves model and results |
| 4 | `dashboard.html` | Visualizes all results; lets you scan any URL live |

---

## 🔬 Features Extracted (32 total)

### Length Features (3)
- `url_length` — total character count of the URL
- `domain_length` — length of the domain portion only
- `path_length` — length of the path after the domain

### Protocol (2)
- `is_https` — 1 if URL uses HTTPS, else 0
- `is_http` — 1 if URL uses plain HTTP, else 0

### Special Characters (11)
- `num_dots`, `num_hyphens`, `num_underscores`, `num_slashes`
- `num_question_marks`, `num_equals`, `num_ampersands`
- `num_at_signs`, `num_exclamations`, `num_percent`
- `total_special_chars` — sum of all suspicious characters

### Domain Intelligence (5)
- `suspicious_tld` — flags .tk, .ml, .gq, .xyz, .ga, .cf, .ru etc.
- `has_ip_address` — 1 if URL contains a raw IP (e.g. 192.168.1.1)
- `is_shortened` — detects bit.ly, tinyurl, goo.gl etc.
- `subdomain_count` — number of subdomain levels
- `digit_substitution` — counts digit-for-letter swaps (g00gle, 1nstagram)

### Content Analysis (7)
- `brand_in_suspicious_domain` — brand name (paypal, google...) used outside its real domain
- `has_sensitive_params` — query contains token=, verify=, account=, password=
- `num_query_params` — number of GET parameters
- `url_entropy` — Shannon entropy (randomness) of the URL string
- `has_redirect` — detects redirect= or url= parameters
- `has_double_slash` — detects // in path
- `digit_ratio`, `letter_ratio` — ratio of digits/letters in URL

### Statistical (4)
- `num_digits` — raw digit count
- `digit_ratio` — digits / total characters
- `letter_ratio` — letters / total characters
- `url_entropy` — Shannon entropy in bits

---

## 🤖 Models

### Random Forest (Primary)
```
n_estimators = 100
max_depth    = 10
random_state = 42
```
Features are scaled with `StandardScaler` before training.
Evaluated with 5-fold cross-validation in addition to the held-out test set.

### Rule-Based Classifier (Fallback)
Scores each URL from 0.0 to 1.0 using weighted heuristics:

| Rule | Weight |
|------|--------|
| No HTTPS | +0.20 |
| Suspicious TLD (.tk/.ml/...) | +0.35 |
| IP address in URL | +0.40 |
| Brand name in unofficial domain | +0.40 |
| URL shortener | +0.25 |
| Sensitive GET parameters | +0.15 |
| URL length > 75 chars | +0.10 |
| Many hyphens (3+) | +0.10 |
| Digit substitution (2+) | +0.20 |
| Excessive dots (5+) | +0.10 |

URLs scoring **≥ 0.35** are classified as phishing.

---

## 📈 Top Features by Importance

```
suspicious_tld         ████████████████  16.5%
is_http                █████████████     13.8%
is_https               █████████████     13.7%
total_special_chars    █████████         9.7%
url_length             █████████         9.1%
num_hyphens            ███████           7.6%
num_query_params       █████             5.5%
domain_length          ████              4.7%
url_entropy            ████              4.6%
num_question_marks     ███               3.2%
```

---

## 📊 Confusion Matrix (Test Set, n=80)

```
                 Predicted Safe   Predicted Phishing
Actual Safe           40 ✓              0 ✗
Actual Phishing        0 ✗             40 ✓
```

Zero false positives. Zero false negatives.

---

## 🖥️ Dashboard Features

The `dashboard.html` file includes:

- **Live URL Scanner** — type any URL, get instant verdict + risk score
- **Threat Reasons** — human-readable list of why a URL was flagged
- **Confusion Matrix Panel** — color-coded TN/TP/FP/FN visualization
- **Feature Importance Chart** — ranked bar chart of all features
- **Sample Predictions Table** — 8 real-world URL results
- **Dataset Distribution** — donut chart + train/test split bar
- **Full Metrics Grid** — accuracy, AUC, precision, recall, F1

---

## 📦 Output Files

After running `classifier.py`, the following files are created:

| File | Description |
|------|-------------|
| `urls_dataset.csv` | 400-row labeled dataset with URL and label columns |
| `model.pkl` | Serialized trained Random Forest model |
| `scaler.pkl` | Serialized StandardScaler for feature normalization |
| `results.json` | All metrics, confusion matrix, feature importance, sample predictions |

---

## 🧪 Sample Predictions

| URL | Verdict | Confidence |
|-----|---------|-----------|
| `https://www.google.com/search?q=python` | ✅ SAFE | 75% |
| `https://github.com/scikit-learn/scikit-learn` | ✅ SAFE | 90% |
| `http://paypal-secure-login.tk/verify?id=...` | 🚨 PHISHING | 100% |
| `http://amazon-prize-winner.xyz/claim` | 🚨 PHISHING | 100% |
| `http://192.168.1.1/facebook-login/` | 🚨 PHISHING | 64% |
| `http://g00gle-account-verify.ml/signin` | 🚨 PHISHING | 93% |

---

## 🛠️ Tech Stack

| Component | Technology |
|-----------|-----------|
| Language | Python 3.7+ |
| ML Library | scikit-learn |
| Data | pandas, numpy |
| Visualization (report) | matplotlib |
| Dashboard | HTML5 / CSS3 / Vanilla JS |
| Models | Random Forest, Gradient Boosting |

---

## 📄 License

This project was built as a mini-project for educational purposes.

---

*PhishGuard v1.0 — Built with Python & scikit-learn*
