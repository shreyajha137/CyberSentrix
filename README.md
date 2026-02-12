# 🛡️ CyberSentrix  
### AI-Powered Scam & URL Threat Intelligence Platform
CyberSentrix is a Machine Learning based web application built with Flask that detects:

- 📩 Spam / Malicious Messages
- 🌐 Phishing / Malicious URLs

It uses Natural Language Processing (NLP) and Feature Engineering techniques to classify content and provide risk scores.

---

## 🚀 Features

✅ Spam message detection using TF-IDF + Logistic Regression  
✅ URL phishing detection using XGBoost  
✅ Risk score probability output  
✅ Trusted domain detection system  
✅ Feature-engineered URL classifier  
✅ Clean and simple Flask web interface  
✅ Probability-based classification (not just binary output)

---

## 🧠 Machine Learning Models Used

### 📩 Message Detection Model
- Text Preprocessing (NLTK)
- Stopword Removal
- Stemming (Porter Stemmer)
- TF-IDF Vectorization
- Logistic Regression Classifier  
- Accuracy: ~95–97%

### 🌐 URL Detection Model
- Custom URL Feature Engineering
- Domain length analysis
- Special character count
- Suspicious keyword detection
- HTTPS & IP detection
- XGBoost Classifier  
- Accuracy: ~85–92%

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
2. Text is cleaned and preprocessed
3. TF-IDF transforms text into numerical features
4. Logistic Regression predicts spam probability
5. Risk score is displayed

### URL Analysis
1. User enters a URL
2. URL features are extracted
3. XGBoost model predicts malicious probability
4. Risk score with confidence is shown
5. Trusted domains are auto-marked safe

---

## 🛠 Tech Stack

- Python
- Flask
- Scikit-Learn
- XGBoost
- NLTK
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
