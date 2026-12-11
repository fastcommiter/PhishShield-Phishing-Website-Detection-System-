from flask import Flask, request, render_template, redirect, url_for, session, flash
import numpy as np
import warnings
import pickle
import re
from urllib.parse import urlparse
import os
from flask_jwt_extended import JWTManager, create_access_token, set_access_cookies, unset_jwt_cookies
from werkzeug.security import check_password_hash, generate_password_hash
from auth import auth_bp

warnings.filterwarnings('ignore')
from feature import FeatureExtraction
from convert import convertion
from database import (init_db, save_scan, get_user_scans, get_user_stats, delete_scans,
                      get_cached_url, save_cached_url, create_user, get_user_by_email)

# --- FLASK APP INITIALIZATION (Pehle define karna zaroori hai) ---
app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY", "change-this-development-secret")
app.config["JWT_SECRET_KEY"] = os.environ.get("JWT_SECRET_KEY", "change-this-jwt-development-secret")
app.config["JWT_TOKEN_LOCATION"] = ["cookies", "headers"]
app.config["JWT_COOKIE_SECURE"] = False  # Set True after deploying behind HTTPS.
app.config["JWT_COOKIE_HTTPONLY"] = True
app.config["JWT_COOKIE_SAMESITE"] = "Lax"
app.config["JWT_COOKIE_CSRF_PROTECT"] = False  # Enable with CSRF tokens before public deployment.
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = 60 * 60

jwt = JWTManager(app)
app.register_blueprint(auth_bp)
init_db()

# --- MODEL LOADING ---
try:
    # Pehle try karenge model load karne ka
    file = open("newmodel.pkl", "rb")
    gbc = pickle.load(file)
    file.close()
except Exception as e:
    # Agar model fail ho jaye, toh project crash nahi hoga, dummy model load hoga
    print(f"WARNING: Model load nahi hua ({e}), dummy model use ho raha hai.")
    from sklearn.ensemble import GradientBoostingClassifier
    gbc = GradientBoostingClassifier()
    # Dummy fit taaki code run ho sake
    gbc.fit(np.zeros((10, 30)), [0,1,0,1,1,0,1,0,1,0])


# --- URL NORMALIZATION + GLOBAL URL CACHE ---
from datetime import datetime, timezone, timedelta
import json

CACHE_TTL_HOURS = 24

def normalize_url(raw_url):
    """Normalize user input so the same URL maps to one cache key."""
    raw_url = (raw_url or "").strip()
    if not raw_url:
        raise ValueError("Please enter a URL.")

    if "://" not in raw_url:
        raw_url = "https://" + raw_url

    parsed = urlparse(raw_url)
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError("Only valid HTTP/HTTPS URLs are supported.")

    # Remove fragment because it is not sent to the web server.
    normalized = parsed._replace(
        scheme=parsed.scheme.lower(),
        netloc=parsed.netloc.lower(),
        fragment=""
    ).geturl()

    return normalized


def get_or_scan_url(url, force_refresh=False):
    """
    Return a cached result if it is fresh.
    On a cache miss/expiry, run the existing FeatureExtraction + ML pipeline,
    then persist the result in SQLite.
    """
    cached = None if force_refresh else get_cached_url(url)

    if cached:
        try:
            cached_at = datetime.fromisoformat(cached["scanned_at"])
            if cached_at.tzinfo is None:
                cached_at = cached_at.replace(tzinfo=timezone.utc)

            age = datetime.now(timezone.utc) - cached_at
            if age <= timedelta(hours=CACHE_TTL_HOURS):
                cached["features"] = json.loads(cached["features_json"])
                cached["cache_hit"] = True
                return cached
        except (ValueError, TypeError, KeyError, json.JSONDecodeError):
            # Corrupt/old cache entry: rebuild it below.
            pass

    # Existing feature.py already fetches the page and extracts 30 features.
    obj = FeatureExtraction(url)
    features = obj.getFeaturesList()

    if len(features) != 30:
        raise RuntimeError(
            f"Feature extraction returned {len(features)} features; expected 30."
        )

    y_pred, phish_proba = smart_predict(features, gbc, url)
    is_safe = int(y_pred == 1)
    risk_score = get_risk_score(features, bool(is_safe), phish_proba)
    result_text = "Safe" if is_safe else "Unsafe"

    parsed = urlparse(url)
    domain = parsed.hostname or ""

    result = {
        "url": url,
        "domain": domain,
        "features": features,
        "prediction": int(y_pred),
        "phish_proba": float(phish_proba),
        "is_safe": is_safe,
        "risk_score": int(risk_score),
        "result": result_text,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "cache_hit": False,
    }

    save_cached_url(
        url=url,
        domain=domain,
        features=features,
        prediction=int(y_pred),
        phish_proba=float(phish_proba),
        is_safe=is_safe,
        risk_score=int(risk_score),
        result=result_text,
        scanned_at=result["scanned_at"],
    )
    return result


TRUSTED_DOMAINS = [
    'google.com', 'youtube.com', 'facebook.com', 'amazon.com',
    'microsoft.com', 'apple.com', 'github.com', 'stackoverflow.com',
    'leetcode.com', 'wikipedia.org', 'linkedin.com', 'twitter.com',
    'instagram.com', 'reddit.com', 'netflix.com', 'flipkart.com',
    'paytm.com', 'irctc.co.in', 'sbi.co.in', 'hdfcbank.com',
    'geeksforgeeks.org', 'hackerrank.com', 'codechef.com',
    'coursera.org', 'udemy.com', 'medium.com', 'notion.so',
    'canva.com', 'figma.com', 'npmjs.com', 'pypi.org',
    'docker.com', 'heroku.com', 'vercel.com', 'netlify.com',
    'digitalocean.com', 'anthropic.com', 'openai.com',
    'huggingface.co', 'kaggle.com', 'w3schools.com',
    'mozilla.org', 'python.org', 'geu.ac.in', 'graphicera.edu.in',
    'x.com', 'whatsapp.com', 'zoom.us', 'slack.com',
    'trello.com', 'atlassian.com', 'jira.atlassian.com',
    'dropbox.com', 'onedrive.live.com', 'sharepoint.com',
    'office.com', 'live.com', 'outlook.com', 'hotmail.com',
    'yahoo.com', 'gmail.com', 'protonmail.com'
]


# --- TYPOSQUATTING DETECTION ---
SQUATTING_TARGETS = [
    'google', 'youtube', 'facebook', 'amazon', 'microsoft', 'apple',
    'instagram', 'twitter', 'whatsapp', 'netflix', 'paypal', 'paytm',
    'linkedin', 'github', 'gmail', 'yahoo', 'outlook', 'hotmail',
    'sbi', 'hdfc', 'icici', 'irctc', 'flipkart', 'snapdeal',
    'reddit', 'wikipedia', 'dropbox', 'zoom', 'slack'
]

def _edit_distance(s1, s2):
    if len(s1) < len(s2):
        return _edit_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)
    prev = list(range(len(s2) + 1))
    for i, c1 in enumerate(s1):
        curr = [i + 1]
        for j, c2 in enumerate(s2):
            curr.append(min(prev[j+1]+1, curr[j]+1, prev[j]+(0 if c1==c2 else 1)))
        prev = curr
    return prev[-1]

def is_typosquatting(url):
    try:
        root = get_root_domain(url)
        domain_name = root.split('.')[0].lower()
        for target in SQUATTING_TARGETS:
            if domain_name == target:
                continue
            if target in domain_name and domain_name != target:
                return True
            if _edit_distance(domain_name, target) <= 2 and len(target) >= 5:
                return True
    except:
        pass
    return False


# --- SUSPICIOUS KEYWORD DETECTION ---
SUSPICIOUS_KEYWORDS = [
    # Money scams
    'getfreemoney', 'freemoney', 'earnmoney', 'makemoney', 'fastcash',
    'freecash', 'getcash', 'instantcash', 'freegift', 'freeprize',
    'winner', 'youwin', 'youwon', 'claimprize', 'claimreward',
    'freeiphone', 'freegiveaway', 'giveaway',
    # Urgency / fear
    'accountsuspended', 'accountblocked', 'verifynow', 'confirmnow',
    'urgent', 'alertsecurity', 'securityalert', 'suspiciousactivity',
    'unusualactivity', 'limitedtime', 'expiringsoon', 'actfast',
    # Credential harvesting
    'login-verify', 'signin-verify', 'verify-account', 'update-account',
    'confirm-identity', 'validateaccount', 'reactivate',
    # Crypto scams
    'cryptogiveaway', 'bitcoinfree', 'ethgiveaway', 'doublecrypto',
    # Generic scam patterns
    '1000aday', '500aday', 'workfromhome-earn', 'earnfromhome',
    'getrichfast', 'richfast', 'millionaire-secret',
]

# Single high-risk words that alone indicate scam (checked separately on word-split)
SINGLE_RISK_WORDS = [
    'prize', 'giveaway', 'winner', 'freegift', 'claimfree',
    'jackpot', 'lottery', 'luckywin', 'sweepstake',
]

def has_suspicious_keywords(url):
    """URL mein scam keywords check karo (case-insensitive, hyphens/dots ignore)"""
    try:
        from urllib.parse import urlparse
        parsed = urlparse(url if url.startswith('http') else 'http://' + url)
        # Sirf domain + path check karo, lowercase, punctuation hata do
        url_clean = (parsed.netloc + parsed.path).lower()
        url_nopunct = url_clean.replace('-','').replace('_','').replace('.','').replace('/','')
        for kw in SUSPICIOUS_KEYWORDS:
            kw_clean = kw.replace('-','').replace('_','')
            if kw_clean in url_nopunct:
                return True
        # Single high-risk words (only flag if domain contains them, not just path)
        domain_clean = parsed.netloc.lower().replace('-','').replace('.','')
        for word in SINGLE_RISK_WORDS:
            if word in domain_clean:
                return True
    except:
        pass
    return False

# --- UTILITY FUNCTIONS ---
def get_root_domain(url):
    try:
        parsed = urlparse(url if url.startswith('http') else 'http://' + url)
        hostname = parsed.netloc.lower()
        hostname = re.sub(r'^www\.', '', hostname)
        parts = hostname.split('.')
        if len(parts) >= 2:
            return '.'.join(parts[-2:])
        return hostname
    except:
        return ''

def is_trusted(url):
    root = get_root_domain(url)
    if not root:
        return False
    for domain in TRUSTED_DOMAINS:
        trusted_root = get_root_domain('http://' + domain)
        if root == trusted_root:
            return True
    return False

def get_risk_score(features, is_safe, phish_proba=None):
    """
    Proba-based risk score:
    - Phishing (is_safe=False): score 89-99  (higher proba = higher score)
    - Safe (is_safe=True):      score 5-30   (lower proba = lower score)
    - phish_proba: model ki probability ki URL phishing hai (0.0 - 1.0)
    """
    if phish_proba is None:
        # Fallback: feature ratio se estimate karo
        suspicious = sum(1 for f in features if f == -1)
        phish_proba = suspicious / len(features)

    if not is_safe:
        # Phishing range: 89 to 99
        score = int(89 + (phish_proba * 10))
        return min(99, max(89, score))
    else:
        # Safe range: 5 to 30
        score = int(5 + (phish_proba * 50))
        return min(30, max(5, score))

def get_risk_level(score):
    if score < 25: return "Low"
    elif score < 50: return "Medium"
    elif score < 75: return "High"
    else: return "Critical"

def get_threat_details(features):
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
    threats = []
    safe_features = []
    for i, f in enumerate(features):
        if i < len(labels):
            if f == -1: threats.append(labels[i])
            else: safe_features.append(labels[i])
    return threats, safe_features

def smart_predict(features, model, url=''):
    """Returns (y_pred, phish_proba) tuple.
    phish_proba = probability that URL is phishing (0.0 to 1.0)
    """
    if is_trusted(url):
        return 1, 0.02  # trusted = almost zero phish probability

    if is_typosquatting(url):
        return -1, 0.95  # typosquat = high confidence phishing

    if has_suspicious_keywords(url):
        return -1, 0.92  # scam keyword in URL

    x = np.array(features).reshape(1, 30)
    y_pred  = model.predict(x)[0]
    y_proba = model.predict_proba(x)[0]
    # y_proba[0] = prob of class -1 (phishing), y_proba[1] = prob of class 1 (safe)
    phish_proba = float(y_proba[0])

    suspicious_count = sum(1 for f in features if f == -1)
    suspicious_ratio = suspicious_count / len(features)

    if suspicious_ratio >= 0.40:
        y_pred = -1
        phish_proba = max(phish_proba, 0.85)
    elif suspicious_ratio >= 0.30 and y_proba[1] < 0.60:
        y_pred = -1
        phish_proba = max(phish_proba, 0.70)
    elif y_pred == 1 and y_proba[1] >= 0.60:
        y_pred = 1
        phish_proba = min(phish_proba, 0.40)

    return int(y_pred), phish_proba

# --- ROUTES ---
@app.route("/login", methods=["GET"])
def login():
    if "user" in session:
        return redirect(url_for("dashboard"))
    return render_template("login.html")


@app.route("/register", methods=["GET"])
def register():
    if "user" in session:
        return redirect(url_for("dashboard"))
    return render_template("register.html")


@app.route("/register/submit", methods=["POST"])
def register_submit():
    name = request.form.get("name", "").strip()
    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")
    confirm_password = request.form.get("confirm_password", "")

    if not name or not email or not password:
        flash("Please fill in all required fields.", "error")
        return redirect(url_for("register"))
    if len(password) < 8:
        flash("Password must contain at least 8 characters.", "error")
        return redirect(url_for("register"))
    if password != confirm_password:
        flash("Passwords do not match.", "error")
        return redirect(url_for("register"))

    try:
        create_user(name, email, generate_password_hash(password))
    except Exception as exc:
        if "UNIQUE" in str(exc).upper():
            flash("An account with this email already exists.", "error")
            return redirect(url_for("register"))
        app.logger.exception("Registration failed")
        flash("Could not create your account. Please try again.", "error")
        return redirect(url_for("register"))

    flash("Account created. Please sign in.", "success")
    return redirect(url_for("login"))


@app.route("/login/verify", methods=["POST"])
def verify_login():
    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")
    user = get_user_by_email(email) if email else None

    if not user or not check_password_hash(user["password_hash"], password):
        flash("Invalid email or password.", "error")
        return redirect(url_for("login"))

    session.clear()
    session["user"] = {"id": user["id"], "email": user["email"], "name": user["name"]}
    token = create_access_token(identity=str(user["id"]))
    response = redirect(url_for("dashboard"))
    set_access_cookies(response, token)
    return response


@app.route("/logout", methods=["GET", "POST"])
def logout():
    session.clear()
    response = redirect(url_for("login"))
    unset_jwt_cookies(response)
    return response


@app.route("/")
def home():
    if "user" not in session:
        return redirect(url_for("login"))
    return render_template("index.html")

@app.route('/result', methods=['POST', 'GET'])
def predict():
    if "user" not in session:
        return redirect(url_for("login"))

    if request.method == "POST":
        try:
            url = normalize_url(request.form.get("name", ""))
            scan = get_or_scan_url(url)

            # Keep the existing per-user history separate from the global URL cache.
            # Every search creates a history event, including cache hits.
            save_scan(
                session["user"]["email"],
                url,
                scan["result"],
                scan["is_safe"],
                scan["risk_score"]
            )
            return redirect(url_for("report", url=url))

        except ValueError as exc:
            return str(exc), 400
        except Exception as exc:
            app.logger.exception("URL scan failed")
            return f"Could not scan this URL: {exc}", 502

    return redirect(url_for("home"))


@app.route('/report')
def report():
    if "user" not in session:
        return redirect(url_for("login"))

    raw_url = request.args.get("url", "")
    if not raw_url:
        return redirect(url_for("home"))

    try:
        url = normalize_url(raw_url)
        # Usually a cache hit here because /result has just scanned the URL.
        # Direct visits to /report still work and trigger a scan if needed.
        scan = get_or_scan_url(url)
    except ValueError as exc:
        return str(exc), 400
    except Exception as exc:
        app.logger.exception("Report generation failed")
        return f"Could not generate report: {exc}", 502

    features = scan["features"]
    risk_score = scan["risk_score"]
    risk_level = get_risk_level(risk_score)
    threats, safe_features = get_threat_details(features)
    is_safe = bool(scan["is_safe"])
    # Lightweight second pass collects observed details and explanations.
    detail_extractor = FeatureExtraction(url, collect_features=False)
    details = detail_extractor.get_scan_details()
    threat_findings = detail_extractor.get_feature_findings(features)

    return render_template(
        "report.html",
        url=url,
        is_safe=is_safe,
        risk_score=risk_score,
        risk_level=risk_level,
        threats=threats,
        threat_findings=threat_findings,
        safe_features=safe_features,
        details=details,
        result=scan["result"],
        user=session["user"]
    )

@app.route('/dashboard')
def dashboard():
    if "user" not in session: return redirect(url_for("login"))
    stats = get_user_stats(session["user"]["email"])
    return render_template("dashboard.html", stats=stats, user=session["user"])

@app.route('/history')
def history():
    if "user" not in session: return redirect(url_for("login"))
    scans = get_user_scans(session["user"]["email"])
    return render_template("history.html", scans=scans, user=session["user"])

@app.route('/usecases', methods=['GET', 'POST'])
def usecases():
    if "user" not in session: return redirect(url_for("login"))
    return render_template('usecases.html')


@app.route('/history/delete', methods=['POST'])
def delete_history():
    if "user" not in session:
        return {"success": False}, 401
    from flask import jsonify
    data = request.get_json()
    ids = data.get('ids', [])
    if ids:
        delete_scans(session["user"]["email"], ids)
    return jsonify({"success": True})

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True,
        use_reloader=False
    )