from __future__ import annotations

from flask import Flask, render_template

from api.routes import api_bp

app = Flask(__name__)
app.register_blueprint(api_bp)


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/dashboard")
def dashboard():
    return render_template("index.html")


@app.route("/packets")
def packets_page():
    return render_template("packets.html")


@app.route("/analytics")
def analytics_page():
    return render_template("analytics.html")


@app.route("/alerts")
def alerts_page():
    return render_template("alerts.html")


@app.route("/network")
def network_page():
    return render_template("network.html")


@app.route("/about")
def about_page():
    return render_template("about.html")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
