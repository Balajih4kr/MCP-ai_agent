from flask import Flask, render_template, request, session, redirect, url_for, flash
import logging
from logging.handlers import RotatingFileHandler
import os
import time

app = Flask(__name__)
app.secret_key = 'super-secret-ecommerce-key'

# Configure logging to a specific file for MCP to monitor
log_dir = "/root/.gemini/antigravity/scratch/ecommerce-demo/logs"
os.makedirs(log_dir, exist_ok=True)
log_file = os.path.join(log_dir, "web_access.log")

# Custom logger to format logs like common access logs or with specific markers
logger = logging.getLogger("ecommerce")
logger.setLevel(logging.INFO)
handler = RotatingFileHandler(log_file, maxBytes=1000000, backupCount=5)
# Using a format that MCP can easily parse if we add patterns
formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(remote_addr)s - "%(method)s %(path)s" - %(status)s - %(message)s')
handler.setFormatter(formatter)
logger.addHandler(handler)

@app.before_request
def log_request():
    request.remote_addr = request.headers.get('X-Forwarded-For', request.remote_addr)
    # We'll attach this for the formatter
    g_log_info = {
        'remote_addr': request.remote_addr,
        'method': request.method,
        'path': request.url, # Use full URL to capture query string for security monitoring
        'status': 200, 
    }
    logger.info(f"Access", extra=g_log_info)

# Mock database
PRODUCTS = [
    {"id": 1, "name": "Cyber-Shield Router", "price": 299, "description": "High-performance security router."},
    {"id": 2, "name": "Encrypted Drive 1TB", "price": 149, "description": "Military grade encryption."},
    {"id": 3, "name": "Privacy Screen Pro", "price": 45, "description": "Protect your display from prying eyes."},
    {"id": 4, "name": "Secure Token Key", "price": 89, "description": "Hardware authentication device."}
]

@app.route("/")
def index():
    query = request.args.get("q", "")
    # INTENTIONAL XSS: The query is reflected without escaping in the template (we'll ensure this in the HTML)
    return render_template("index.html", products=PRODUCTS, query=query)

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        
        # INTENTIONAL BRUTE FORCE TARGET: Simple check
        if username == "admin" and password == "p@ssword123":
            session["user"] = "admin"
            logger.info(f"Successful login for user: {username}", extra={'remote_addr': request.remote_addr, 'method': 'POST', 'path': '/login', 'status': 200})
            return redirect(url_for("admin"))
        else:
            # MCP will look for "authentication failure" or "Failed login"
            logger.warning(f"authentication failure for user: {username}", extra={'remote_addr': request.remote_addr, 'method': 'POST', 'path': '/login', 'status': 401})
            flash("Invalid credentials", "danger")
            
    return render_template("login.html")

@app.route("/admin")
def admin():
    if "user" not in session:
        return redirect(url_for("login"))
    return "Welcome to the Admin Dashboard. Only authorized personnel should see this."

@app.route("/logout")
def logout():
    session.pop("user", None)
    return redirect(url_for("index"))

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=9000)
