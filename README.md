# 🛡️ PhishScope AI – Intelligent Phishing Email Detector

An AI-powered phishing email detection system built using Python and Machine Learning. PhishScope AI analyzes email content, sender information, suspicious URLs, domain patterns, and email authentication indicators to identify potential phishing threats.

## 🚀 Project Overview

PhishScope AI is designed to help users identify suspicious emails and understand potential phishing indicators before interacting with them.

The system combines Machine Learning classification with rule-based security analysis to provide a more informative email security assessment.

## ✨ Key Features

- **Machine Learning Detection:** Compares Naive Bayes, Logistic Regression, and Linear SVM models and saves the best-performing model.
- **Email Content Analysis:** Examines email text for suspicious wording and phishing indicators.
- **Sender Analysis:** Checks sender information and Reply-To mismatches.
- **URL Analysis:** Identifies suspicious URLs, disguised links, and lookalike domains.
- **Email Authentication:** Analyzes SPF, DKIM, and DMARC results from `.eml` files.
- **Attachment Risk Detection:** Identifies potentially risky attachment types without opening them.
- **Rule-Based Scoring:** Assigns warning points to suspicious indicators.

## ⚙️ How It Works

1. **Email Input:** The user provides a sender address and email content or an `.eml` file.
2. **Data Processing:** The application processes the submitted email.
3. **Machine Learning Analysis:** The trained model classifies the email based on learned patterns.
4. **Security Checks:** Rule-based checks examine suspicious wording, URLs, domains, and email indicators.
5. **Result Generation:** The application presents its phishing detection assessment.

## 🧠 Machine Learning Algorithms

PhishScope AI compares three classification algorithms:

| Algorithm | Purpose |
|---|---|
| Naive Bayes | Probabilistic text classification |
| Logistic Regression | Binary classification |
| Linear SVM | Classification using a separating boundary |

The best-performing model is saved for application use.

## 🛠️ Technologies Used

- **Python** – Core programming language
- **Flask** – Web application backend
- **Scikit-learn** – Machine Learning algorithms
- **HTML** – Webpage structure
- **CSS** – User interface styling
- **JavaScript** – Frontend functionality
- **Pandas** – Dataset processing
- **Joblib** – Model saving and loading

## 📂 Project Structure

```text
PhishScope-AI/
│
├── app.py
├── detector.py
├── train.py
├── eml.py
├── emails.csv
├── model.joblib
├── requirements.txt
├── README.md
│
├── static/
│   ├── app.js
│   └── style.css
│
└── templates/
    └── index.html
```

## 📊 Dataset

This project uses the **Phishing Email Dataset by Naser Abdullah Alam**.

Dataset:
https://www.kaggle.com/datasets/naserabdullahalam/phishing-email-dataset

The dataset combines multiple email collections, including Enron, Ling, CEAS, Nazario, Nigerian fraud, and SpamAssassin.

Download the dataset, place `phishing_email.csv` in the project directory, and train the model.

Please check the dataset's licensing and usage terms before redistribution.

## 💻 Installation & Setup

### 1. Clone the repository

```bash
git clone https://github.com/aryanshete2007-sketc/PhishScope-AI.git
cd PhishScope-AI
```

### 2. Create a virtual environment

```bash
python -m venv venv
```

### 3. Activate the environment

Windows:

```bash
venv\Scripts\activate
```

Linux / macOS:

```bash
source venv/bin/activate
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

### 5. Train the Machine Learning model

```bash
python train.py phishing_email.csv
```

### 6. Run the application

```bash
python app.py
```

Open your browser:

```text
http://127.0.0.1:5000
```

**Note:** Without the external dataset, the application falls back to 30 demo emails.

## ⚠️ Limitations

- Rule-based scoring uses manually selected points.
- Email authentication results depend on the headers supplied by the sending mail server.
- Older datasets may not represent modern phishing techniques.
- Attachments are not opened or executed.
- Machine Learning predictions are not guaranteed to identify every phishing email.

## 🔮 Future Improvements

- Real-time URL reputation checking.
- Threat intelligence API integration.
- Advanced domain spoofing detection.
- Improved Machine Learning accuracy using larger datasets.
- Email header visualization.
- Detailed threat analysis reports.
- Improved security dashboard and analytics.

## 👨‍💻 Developer

**Aryan Shete**

Third-Year B.Sc. Cyber Security Student

GitHub: https://github.com/aryanshete2007-sketc

---

⭐ If you find this project interesting, consider giving the repository a star!

**Disclaimer:** PhishScope AI is an educational cybersecurity project. Its results should not be treated as a guarantee that an email is safe or malicious.
