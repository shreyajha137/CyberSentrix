from flask import Flask, request, render_template
import joblib
import numpy as np
import re
import string
import nltk
from urllib.parse import urlparse
from nltk.corpus import stopwords
from nltk.stem import PorterStemmer

nltk.download('stopwords')

app = Flask(__name__)

# ==========================
# LOAD TRAINED MODELS
# ==========================
url_model = joblib.load("models/url_model.pkl")
msg_model = joblib.load("models/message_model.pkl")
tfidf = joblib.load("models/tfidf_vectorizer.pkl")

stemmer = PorterStemmer()
stop_words = set(stopwords.words('english'))

# ==========================
# TEXT PREPROCESSING
# ==========================
def preprocess_text(text):
    text = text.lower()
    text = re.sub(r'\d+', '', text)
    text = text.translate(str.maketrans('', '', string.punctuation))
    words = text.split()
    words = [stemmer.stem(word) for word in words if word not in stop_words]
    return " ".join(words)

# ==========================
# IMPROVED URL FEATURE EXTRACTION
# ==========================
def extract_url_features(url):
    parsed = urlparse(url)

    features = []

    # Length-based features
    features.append(len(url))
    features.append(len(parsed.netloc))
    features.append(len(parsed.path))

    # Special character counts
    features.append(url.count('.'))
    features.append(url.count('-'))
    features.append(url.count('@'))
    features.append(url.count('?'))
    features.append(url.count('%'))
    features.append(url.count('='))
    features.append(url.count('_'))
    features.append(url.count('&'))

    # HTTPS check
    features.append(1 if parsed.scheme == "https" else 0)

    # IP address detection
    features.append(1 if re.match(r"^\d+\.\d+\.\d+\.\d+$", parsed.netloc) else 0)

    # Digit in domain
    features.append(1 if re.search(r"\d", parsed.netloc) else 0)

    # Suspicious keywords
    suspicious_words = ["login", "verify", "secure", "account", "update", "bank", "free"]
    features.append(1 if any(word in url.lower() for word in suspicious_words) else 0)

    return np.array([features])

# ==========================
# HOME PAGE
# ==========================
@app.route("/")
def home():
    return render_template("index.html")

# ==========================
# MESSAGE ANALYSIS
# ==========================
@app.route("/analyze-message", methods=["POST"])
def analyze_message():
    file = request.files["file"]

    try:
        content = file.read().decode("utf-8")
    except:
        return render_template(
            "index.html",
            message="❌ Unable to read file. Please upload a .txt file."
        )

    cleaned = preprocess_text(content)
    vector = tfidf.transform([cleaned])

    prediction = msg_model.predict(vector)[0]
    probability = msg_model.predict_proba(vector)[0][1] * 100

    if prediction == 1:
        result = f"⚠️ Malicious / Spam Detected (Risk Score: {probability:.2f}%)"
    else:
        result = f"✅ Safe Content (Confidence: {100 - probability:.2f}%)"

    return render_template(
        "index.html",
        message=result,
        risk_score=probability
    )

# ==========================
# URL ANALYSIS
# ==========================
@app.route("/analyze-url", methods=["POST"])
def analyze_url():
    input_url = request.form["url"].strip()

    # Add scheme if missing
    if not input_url.startswith(("http://", "https://")):
        input_url = "http://" + input_url

    parsed = urlparse(input_url)
    domain = parsed.netloc.lower()

    # ===== Trusted Domain Override =====
    trusted_domains = [
        "google.com",
        "youtube.com",
        "github.com",
        "amazon.com",
        "microsoft.com",
        "linkedin.com",
        "facebook.com",
        "apple.com"
    ]

    if any(trusted in domain for trusted in trusted_domains):
        predicted_class = "✅ Safe (Trusted Domain)"
        probability = 0
        return render_template(
            "index.html",
            predicted_class=predicted_class,
            input_url=input_url,
            url_risk_score=probability
        )

    # ===== Feature Extraction =====
    features = extract_url_features(input_url)

    # ===== Probability-Based Decision =====
    probability = url_model.predict_proba(features)[0][1] * 100

    if probability > 65:
        predicted_class = f"⚠️ Malicious (Risk Score: {probability:.2f}%)"
    else:
        predicted_class = f"✅ Safe (Confidence: {100 - probability:.2f}%)"

    return render_template(
        "index.html",
        predicted_class=predicted_class,
        input_url=input_url,
        url_risk_score=probability
    )

# ==========================
# RUN APP
# ==========================
if __name__ == "__main__":
    app.run(debug=True)