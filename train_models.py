import joblib
import numpy as np
import os
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from sklearn.pipeline import make_pipeline, make_union

from features import normalize

os.makedirs("models", exist_ok=True)


# ---------- MESSAGE MODEL ----------
def message_model():
    return make_pipeline(
        make_union(
            TfidfVectorizer(ngram_range=(1, 2), min_df=2, sublinear_tf=True),
            TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5),
                            min_df=2, sublinear_tf=True),
        ),
        LogisticRegression(C=10, max_iter=3000, class_weight="balanced"),
    )


spam = pd.read_csv("spam.csv", encoding="latin-1")[["v1", "v2"]]
spam = spam.drop_duplicates("v2")
X, y = spam["v2"], (spam["v1"] == "spam").astype(int)
X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.2,
                                          stratify=y, random_state=42)
print("MESSAGE MODEL")
print(classification_report(y_te, message_model().fit(X_tr, y_tr).predict(X_te)))
# final model uses all the data
joblib.dump(message_model().fit(X, y), "models/message_model.pkl", compress=3)


# ---------- URL MODEL ----------
def url_model(data):
    # Also learn every benign site's plain homepage as benign
    hosts = data.loc[data.y == 0, "host"].drop_duplicates()
    urls = pd.concat([data.url, hosts])
    labels = np.concatenate([data.y.values, np.zeros(len(hosts), dtype=int)])
    model = make_pipeline(
        TfidfVectorizer(preprocessor=normalize, analyzer="char",
                        ngram_range=(3, 5), min_df=5, max_features=200_000,
                        sublinear_tf=True, dtype=np.float32),
        LogisticRegression(C=5, class_weight="balanced", solver="liblinear"),
    )
    return model.fit(urls, labels)


def site(host):
    """Approximate registered domain, so one site never lands in both splits."""
    parts = host.split(":")[0].split(".")
    if all(p.isdigit() for p in parts):
        return host
    n = 3 if len(parts) > 2 and parts[-2] in ("co", "com", "org", "net", "gov", "ac", "edu") else 2
    return ".".join(parts[-n:])


df = pd.read_csv("malicious_phish.csv").dropna()
df["y"] = (df["type"] != "benign").astype(int)
df["key"] = df["url"].map(normalize)
df = df.drop_duplicates("key")
df["host"] = df["key"].str.split(r"[/?#]", n=1, regex=True).str[0]

train_i, test_i = next(GroupShuffleSplit(1, test_size=0.2, random_state=42)
                       .split(df, groups=df["host"].map(site)))
train, test = df.iloc[train_i], df.iloc[test_i]
print("URL MODEL (tested on websites not seen in training)")
print(classification_report(test.y, url_model(train).predict(test.url), digits=3))
joblib.dump(url_model(df), "models/url_model.pkl", compress=3)
