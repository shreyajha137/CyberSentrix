from urllib.parse import urlparse

import joblib
from flask import Flask, request, render_template

app = Flask(__name__)

# Each model is a full pipeline: it takes raw text and does its own preparation
url_model = joblib.load("models/url_model.pkl")
msg_model = joblib.load("models/message_model.pkl")

TRUSTED_DOMAINS = [
    "google.com", "youtube.com", "github.com", "amazon.com",
    "microsoft.com", "linkedin.com", "facebook.com", "apple.com",
]


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/analyze-message", methods=["POST"])
def analyze_message():
    file = request.files["file"]
    try:
        content = file.read().decode("utf-8")
    except UnicodeDecodeError:
        return render_template(
            "index.html",
            message="❌ Unable to read file. Please upload a .txt file.")

    probability = msg_model.predict_proba([content])[0][1] * 100
    if probability > 50:
        result = "⚠️ Malicious / Spam Detected"
    else:
        result = "✅ Looks Safe"
    return render_template("index.html", message=result,
                           risk_score=round(probability, 1))


def is_trusted(url):
    host = urlparse(url).hostname or ""
    return any(host == d or host.endswith("." + d) for d in TRUSTED_DOMAINS)


@app.route("/analyze-url", methods=["POST"])
def analyze_url():
    input_url = request.form["url"].strip()
    if not input_url.lower().startswith(("http://", "https://")):
        input_url = "http://" + input_url

    try:
        trusted = is_trusted(input_url)
    except ValueError:
        return render_template("index.html", predicted_class="❌ Invalid URL",
                               input_url=input_url)

    if trusted:
        probability, label = 0, "✅ Safe (Trusted Domain)"
    else:
        probability = url_model.predict_proba([input_url])[0][1] * 100
        if probability >= 80:
            label = "⚠️ Malicious"
        elif probability >= 50:
            label = "🟡 Suspicious - check carefully"
        else:
            label = "✅ Probably Safe"

    return render_template("index.html", predicted_class=label,
                           input_url=input_url,
                           url_risk_score=round(probability, 1))


if __name__ == "__main__":
    app.run()
