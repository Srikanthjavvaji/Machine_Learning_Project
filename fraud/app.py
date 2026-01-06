from flask import Flask, render_template, request
import joblib
import re
import ssl
import socket
import tldextract
import whois
import requests
import ipaddress
from datetime import datetime

app = Flask(__name__)
model = joblib.load("url_model.pkl")

# ---------- SSL CHECK ----------
def check_ssl(domain):
    try:
        context = ssl.create_default_context()
        with context.wrap_socket(socket.socket(), server_hostname=domain) as s:
            s.settimeout(3)
            s.connect((domain, 443))
        return 1
    except:
        return 0

# ---------- DOMAIN AGE ----------
def domain_age(domain):
    try:
        w = whois.whois(domain)
        cd = w.creation_date
        if isinstance(cd, list):
            cd = cd[0]
        if cd is None:
            return 0
        return (datetime.now() - cd).days
    except:
        return 0

# ---------- REPUTATION ----------
API_KEY = "YOUR_GOOGLE_SAFE_BROWSING_API_KEY"

def check_reputation(url):
    try:
        endpoint = (
            "https://safebrowsing.googleapis.com/v4/"
            f"threatMatches:find?key={API_KEY}"
        )
        payload = {
            "client": {"clientId": "fraud-checker", "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}]
            }
        }
        r = requests.post(endpoint, json=payload, timeout=5)
        return 1 if r.json().get("matches") else 0
    except:
        return 0

# ---------- PRIVATE IP CHECK ----------
def is_private_ip(url):
    try:
        ip = re.findall(r'\d+\.\d+\.\d+\.\d+', url)[0]
        return ipaddress.ip_address(ip).is_private
    except:
        return False

# ---------- FEATURE EXTRACTION ----------
def extract_features(url):
    features = []
    url_lower = url.lower()

    features.append(len(url))
    features.append(url.count('.'))
    features.append(url.count('-'))
    features.append(url.count('@'))
    features.append(url.count('?'))
    features.append(url.count('='))
    features.append(url.count('/'))
    features.append(1 if url.startswith("https") else 0)
    features.append(1 if re.search(r'\d+\.\d+\.\d+\.\d+', url) else 0)

    ext = tldextract.extract(url)
    domain = ext.domain + "." + ext.suffix if ext.suffix else ext.domain
    features.append(len(ext.domain))

    features.append(check_ssl(domain))
    features.append(domain_age(domain))
    features.append(check_reputation(url))

    suspicious_words = [
        'login','verify','update','secure','account',
        'bank','payment','confirm','wallet','password',
        'free','job'
    ]
    features.append(sum(word in url_lower for word in suspicious_words))

    return features

# ---------- ROUTES ----------
@app.route("/")
def home():
    return render_template("index.html")

@app.route("/predict", methods=["POST"])
def predict():
    url = request.form["url"].strip().lower()

    # 🚨 RULE 1: IP-based URL
    if re.search(r'\d+\.\d+\.\d+\.\d+', url):
        return render_template(
            "index.html",
            prediction="Fraudulent ❌ (IP-based URL detected)"
        )

    # 🚨 RULE 2: Private IP
    if is_private_ip(url):
        return render_template(
            "index.html",
            prediction="Fraudulent ❌ (Private IP URL)"
        )

    # 🚨 RULE 3: Strong phishing keywords
    phishing_keywords = [
        "login", "verify", "password",
        "bank", "wallet", "payment"
    ]
    if any(word in url for word in phishing_keywords):
        return render_template(
            "index.html",
            prediction="Fraudulent ❌ (Phishing keyword detected)"
        )

    # 🤖 MACHINE LEARNING PREDICTION
    features = extract_features(url)
    prediction = model.predict([features])[0]

    if prediction == 0:
        result = "Safe ✅"
    elif prediction == 1:
        result = "Suspicious ⚠️"
    else:
        result = "Fraudulent ❌"

    return render_template("index.html", prediction=result)

if __name__ == "__main__":
    app.run(debug=True)
