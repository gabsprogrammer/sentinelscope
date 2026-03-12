"""
SentinelScope - Vulnerable Demo Application
A deliberately misconfigured Flask app for demonstrating SentinelScope analysis.

⚠️ WARNING: This application is INTENTIONALLY insecure for testing purposes.
   DO NOT deploy this in any production or public environment.
"""

import os
import pickle
import yaml
import sqlite3

from flask import Flask, request, render_template_string, jsonify, redirect

# INSECURE: Debug mode enabled
app = Flask(__name__)
app.debug = True

# INSECURE: Hardcoded secret key
app.secret_key = "super_secret_key_12345_do_not_use_in_production"

# INSECURE: Hardcoded database password
DB_PASSWORD = "admin123"
API_KEY = "sk-1234567890abcdefghijklmnopqrstuvwxyz"

# INSECURE: Permissive CORS
@app.after_request
def add_headers(response):
    response.headers["Access-Control-Allow-Origin"] = "*"
    # MISSING: Security headers intentionally omitted for demo
    # No CSP, HSTS, X-Frame-Options, etc.
    return response


@app.route("/")
def index():
    # INSECURE: Using render_template_string (potential SSTI)
    return render_template_string("""
    <!DOCTYPE html>
    <html>
    <head>
        <title>Vulnerable Demo App</title>
        <script src="https://cdn.jsdelivr.net/npm/jquery@3.6.0/dist/jquery.min.js"></script>
        <script>
            // INSECURE: API key in frontend code
            const API_KEY = "sk-demo-1234567890abcdef";
            const OPENAI_ENDPOINT = "/api/chat";

            // INSECURE: Using eval
            function processUserInput(input) {
                return eval(input);
            }

            // INSECURE: innerHTML with user data
            function displayMessage(html) {
                document.getElementById("output").innerHTML = html;
            }

            // INSECURE: Storing token in localStorage
            localStorage.setItem("auth_token", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9");

            // AI indicator: Temperature config
            const config = {
                temperature: 0.7,
                max_tokens: 4096,
                model_name: "gpt-4o",
                system_prompt: "You are a helpful assistant"
            };
        </script>
    </head>
    <body>
        <h1>🔓 Vulnerable Demo Application</h1>
        <p>This application is intentionally insecure for SentinelScope testing.</p>
        <div id="output"></div>
        <form method="POST" action="/search">
            <input type="text" name="query" placeholder="Search..." />
            <input type="password" name="admin_key" placeholder="Admin Key" />
            <button type="submit">Search</button>
        </form>
        <a href="/admin">Admin Panel</a>
        <a href="/api/chat">AI Chat</a>
        <a href="/debug">Debug Info</a>
    </body>
    </html>
    """)


@app.route("/search", methods=["POST"])
def search():
    query = request.form.get("query", "")
    # INSECURE: SQL injection via string formatting
    conn = sqlite3.connect(":memory:")
    cursor = conn.cursor()
    cursor.execute(f"SELECT * FROM items WHERE name LIKE '%{query}%'")
    return jsonify({"results": []})


@app.route("/api/chat", methods=["GET", "POST"])
def chat():
    # AI-related endpoint (indicator for AI detector)
    return jsonify({
        "response": "This is a simulated AI response",
        "model": "demo-model",
    })


@app.route("/api/completion", methods=["POST"])
def completion():
    return jsonify({"choices": [{"text": "demo completion"}]})


@app.route("/admin")
def admin():
    return "<h1>Admin Panel</h1><p>No authentication required!</p>"


@app.route("/debug")
def debug():
    # INSECURE: Exposing debug information
    return jsonify({
        "debug": True,
        "python_version": os.sys.version,
        "env_vars": dict(os.environ),
    })


@app.route("/upload", methods=["POST"])
def upload():
    # INSECURE: No file validation
    f = request.files.get("file")
    if f:
        f.save(os.path.join("/tmp/uploads", f.filename))
    return "OK"


@app.route("/load-data", methods=["POST"])
def load_data():
    # INSECURE: pickle deserialization of user input
    data = request.get_data()
    obj = pickle.loads(data)
    return str(obj)


@app.route("/config.json")
def config():
    # INSECURE: Exposing configuration
    return jsonify({
        "database_url": "postgresql://admin:password123@db.internal:5432/prod",
        "secret_key": app.secret_key,
        "api_key": API_KEY,
    })


@app.route("/.env")
def env_file():
    return "DB_PASS=supersecret\\nSECRET_KEY=changeme\\n"


@app.route("/robots.txt")
def robots():
    return "User-agent: *\\nDisallow: /admin\\nDisallow: /debug\\nDisallow: /config.json"


@app.route("/sitemap.xml")
def sitemap():
    return """<?xml version="1.0" encoding="UTF-8"?>
    <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
        <url><loc>http://localhost:9000/</loc></url>
        <url><loc>http://localhost:9000/api/chat</loc></url>
        <url><loc>http://localhost:9000/search</loc></url>
    </urlset>
    """


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=9000, debug=True)
