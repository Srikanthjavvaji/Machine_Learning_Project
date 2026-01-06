import pandas as pd
import joblib
import re
import tldextract
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split

# ---------- FEATURE EXTRACTION (OFFLINE SAFE) ----------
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

    domain = tldextract.extract(url).domain
    features.append(len(domain))

    # Placeholders for real-time checks
    features.append(0)   # SSL
    features.append(0)   # Domain age
    features.append(0)   # Reputation

    suspicious_words = [
        'login','verify','update','secure','account',
        'bank','payment','confirm','wallet','password',
        'free','job'
    ]
    features.append(sum(word in url_lower for word in suspicious_words))

    return features

# ---------- LOAD DATA ----------
df = pd.read_csv("url_fraud_dataset_60000.csv")
X = df["url"].apply(extract_features).tolist()
y = df["label"]

# ---------- SPLIT ----------
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, stratify=y, random_state=42
)

# ---------- TRAIN MODEL ----------
model = RandomForestClassifier(
    n_estimators=200,
    class_weight={0:1, 1:1.5, 2:3},
    random_state=42
)
model.fit(X_train, y_train)

# ---------- SAVE ----------
joblib.dump(model, "url_model.pkl")

print("✅ Model trained successfully (offline-safe)")
