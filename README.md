# 🛡️ CyberSentrix  
### AI-Powered Scam & URL Threat Intelligence Platform
CyberSentrix is a Machine Learning based web application built with Flask that detects:

- 📩 Spam / Malicious Messages
- 🌐 Phishing / Malicious URLs

It uses Natural Language Processing (NLP) and Feature Engineering techniques to classify content and provide risk scores.

---

## 🚀 Features

✅ Spam message detection using word and character TF-IDF + Logistic Regression  
✅ URL phishing detection using character n-grams + Logistic Regression  
✅ Risk score probability output  
✅ Trusted domain detection system  
✅ Safe / Suspicious / Malicious levels  
✅ Clean and simple Flask web interface  
✅ Probability-based classification (not just binary output)

---

## 🧠 Machine Learning Models Used

### 📩 Message Detection Model
- Word and character TF-IDF
- Logistic Regression Classifier  
- Spam class (5-fold CV): precision 97%, recall 95%

### 🌐 URL Detection Model
- Same URL normalization in training and in the app
- Character n-gram TF-IDF
- Logistic Regression Classifier  
- On unseen websites: about 87% accuracy, 81% recall, 9% false positives

---
CyberSentrix/ │ ├── app.py ├── train_models.py ├── spam.csv ├── malicious_phish.csv │ ├── models/                # Generated after running train_models.py │ ├── templates/ │   └── index.html │ ├── requirements.txt ├── .gitignore └── README.md

## installation and set up
1. Clone the repository
2. Install the requirements or dependencies
3. Train the models
4. Run the application and open in browser

---

## 📊 Dataset Sources

- SMS Spam Collection Dataset – Kaggle  
- Malicious URL Dataset – Kaggle  

These datasets are used for training the ML models.

---

## 🔍 How It Works

### Message Analysis
1. User uploads a `.txt` file
2. The model prepares the raw text
3. TF-IDF transforms text into numerical features
4. Logistic Regression predicts spam probability
5. Risk score is displayed

### URL Analysis
1. User enters a URL
2. URL is normalized and split into character n-grams
3. Logistic Regression predicts malicious probability
4. Risk score with confidence is shown
5. Trusted domains are auto-marked safe

---

## 🛠 Tech Stack

- Python
- Flask
- Scikit-Learn
- Pandas
- NumPy
- HTML / CSS

---

## 📈 Future Improvements

- Domain reputation checking
- WHOIS integration
- Real-time blacklist API
- Chrome Extension version
- Deployment on cloud (Render / AWS)

---
