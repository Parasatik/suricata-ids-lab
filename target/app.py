"""Minimal Flask HTTP target application for the IDS testbed."""

from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/", methods=["GET"])
def index():
    """Return a normal home page response."""
    return "IDS Testbed Target - Home", 200


@app.route("/search", methods=["GET"])
def search():
    """Simulate a search endpoint reflecting the query parameter."""
    query = request.args.get("q", "")
    return jsonify({"endpoint": "search", "query": query}), 200


@app.route("/login", methods=["GET"])
def login():
    """Simulate a login endpoint accepting a user query parameter."""
    user = request.args.get("user", "")
    return jsonify({"endpoint": "login", "user": user}), 200


@app.route("/health", methods=["GET"])
def health():
    """Lightweight container healthcheck endpoint."""
    return jsonify({"status": "ok"}), 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, threaded=True)
