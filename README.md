# PhishScope: AI phishing email detector

    python3 -m venv venv && source venv/bin/activate
    pip install -r requirements.txt
    python train.py phishing_email.csv   # recommended, see below
    python app.py                        # http://127.0.0.1:5000

## Dataset (do this first)
Download "Phishing Email Dataset" by Naser Abdullah Alam:
https://www.kaggle.com/datasets/naserabdullahalam/phishing-email-dataset
Put phishing_email.csv in this folder and run train.py. It combines Enron, Ling, CEAS,
Nazario, Nigerian fraud and SpamAssassin mail, so it includes spam as well as phishing.
Say so in your report, and check the dataset's terms. Training may take a while.
Without it the app falls back to 30 demo emails.

## Features
- Compares Naive Bayes, logistic regression and linear SVM; saves the best
- .eml analysis: SPF/DKIM/DMARC results, Reply-To mismatch, disguised links, risky attachments
- URL, lookalike domain and wording rules, with points for each warning

## Limitations
Rule points are hand-chosen. Header results are only as trustworthy as the mail server
that wrote them. Old datasets may miss modern phishing. Attachments are not opened.
