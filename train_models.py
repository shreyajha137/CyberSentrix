import pandas as pd
import numpy as np
import re
import string
import joblib
import nltk

from nltk.corpus import stopwords
from nltk.stem import PorterStemmer
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score
from xgboost import XGBClassifier

nltk.download('stopwords')

# MESSAGE MODEL TRAINING

spam_df = pd.read_csv("spam.csv", encoding="latin-1")
spam_df = spam_df[['v1', 'v2']]
spam_df.columns = ['label', 'message']
spam_df['label'] = spam_df['label'].map({'ham': 0, 'spam': 1})

stemmer = PorterStemmer()
stop_words = set(stopwords.words('english'))

def preprocess_text(text):
    text = text.lower()
    text = re.sub(r'\d+', '', text)
    text = text.translate(str.maketrans('', '', string.punctuation))
    words = text.split()
    words = [stemmer.stem(word) for word in words if word not in stop_words]
    return " ".join(words)

spam_df['cleaned'] = spam_df['message'].apply(preprocess_text)

tfidf = TfidfVectorizer(max_features=5000, ngram_range=(1,2))
X_text = tfidf.fit_transform(spam_df['cleaned'])
y_text = spam_df['label']

X_train, X_test, y_train, y_test = train_test_split(
    X_text, y_text, test_size=0.2, random_state=42
)

msg_model = LogisticRegression(max_iter=1000)
msg_model.fit(X_train, y_train)

print("Message Model Accuracy:", accuracy_score(y_test, msg_model.predict(X_test)))

joblib.dump(msg_model, "models/message_model.pkl")
joblib.dump(tfidf, "models/tfidf_vectorizer.pkl")



# URL MODEL TRAINING (XGBoost)

from urllib.parse import urlparse

url_df = pd.read_csv("malicious_phish.csv")

# Convert label
url_df['type'] = url_df['type'].map({
    'benign': 0,
    'phishing': 1,
    'malware': 1,
    'defacement': 1
})

def extract_features(url):
    parsed = urlparse(url)

    features = []

    # Length features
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

    return features

# Drop missing labels
url_df = url_df.dropna()

X_url = np.array(url_df['url'].apply(extract_features).tolist())
y_url = url_df['type']

X_train_u, X_test_u, y_train_u, y_test_u = train_test_split(
    X_url, y_url, test_size=0.2, random_state=42
)

# Better XGBoost config
url_model = XGBClassifier(
    n_estimators=200,
    max_depth=6,
    learning_rate=0.1,
    scale_pos_weight = len(y_train_u[y_train_u==0]) / len(y_train_u[y_train_u==1]),
    use_label_encoder=False,
    eval_metric='logloss'
)

url_model.fit(X_train_u, y_train_u)

print("URL Model Accuracy:", accuracy_score(y_test_u, url_model.predict(X_test_u)))

joblib.dump(url_model, "models/url_model.pkl")