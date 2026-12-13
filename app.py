from flask import Flask, render_template, request

from detector import Detector
from eml import read_eml

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2_000_000
detector = Detector()
history = []  # kept in memory only, cleared on restart


@app.route("/", methods=["GET", "POST"])
def home():
    email = request.form.get("email", "")
    sender = request.form.get("sender", "")
    result, error = None, None
    if request.method == "POST":
        upload = request.files.get("eml")
        try:
            if upload and upload.filename:
                data = read_eml(upload.read())
                name = upload.filename
            else:
                data = {"text": email, "sender": sender}
                name = email[:50]
            if not data["text"].strip():
                error = "Paste the email text or choose a .eml file."
            else:
                result = detector.analyse(**data)
                history.insert(0, {"name": name, **result})
                del history[8:]
        except (ValueError, LookupError):
            error = "That file could not be read. Try another .eml file."
    return render_template("index.html", r=result, error=error, email=email,
                           sender=sender, history=history)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
