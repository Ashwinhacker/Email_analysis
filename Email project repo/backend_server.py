import json
import sqlite3
import hashlib
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from datetime import datetime

DB_NAME = "email_security.db"


# ================= DATABASE SETUP ================= #

def init_db():
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()

    # Spam Analysis Table
    c.execute("""
    CREATE TABLE IF NOT EXISTS spam_analysis (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email_hash TEXT,
        content_preview TEXT,
        is_spam INTEGER,
        spam_probability REAL,
        confidence REAL,
        analyzed_at TEXT
    )
    """)

    # Header Analysis Table
    c.execute("""
    CREATE TABLE IF NOT EXISTS header_analysis (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email_hash TEXT,
        analyzed_at TEXT
    )
    """)

    # Statistics Table
    c.execute("""
    CREATE TABLE IF NOT EXISTS statistics (
        id INTEGER PRIMARY KEY,
        total_spam_analyzed INTEGER,
        total_ham_analyzed INTEGER,
        total_headers_analyzed INTEGER,
        last_updated TEXT
    )
    """)

    c.execute("SELECT COUNT(*) FROM statistics")
    if c.fetchone()[0] == 0:
        c.execute("""
        INSERT INTO statistics VALUES (1, 0, 0, 0, ?)
        """, (datetime.now().strftime("%Y-%m-%d %H:%M:%S"),))

    conn.commit()
    conn.close()


# ================= SPAM ANALYSIS ================= #

SPAM_WORDS = ["free", "win", "money", "cash", "prize", "offer", "buy", "cheap", "guaranteed"]
HAM_WORDS = ["meeting", "project", "report", "review", "schedule", "team", "thanks"]


def analyze_spam(email_text):
    words = re.findall(r'\b\w+\b', email_text.lower())

    spam_features = []
    ham_features = []
    spam_score = 0

    for word in words:
        if word in SPAM_WORDS:
            spam_features.append({"word": word, "weight": 0.9})
            spam_score += 1
        elif word in HAM_WORDS:
            ham_features.append({"word": word, "weight": 0.8})

    spam_probability = min(100, spam_score * 15)
    is_spam = spam_probability > 40
    confidence = min(100, 60 + spam_score * 5)

    patterns = {
        "has_all_caps": email_text.isupper(),
        "has_multiple_exclamations": "!!" in email_text,
        "has_money_symbols": "$" in email_text,
        "has_links": "http" in email_text.lower(),
        "high_caps_ratio": sum(1 for c in email_text if c.isupper()) > len(email_text) * 0.3
    }

    return {
        "is_spam": is_spam,
        "spam_probability": round(spam_probability, 2),
        "confidence": round(confidence, 2),
        "spam_features": spam_features,
        "ham_features": ham_features,
        "patterns": patterns,
        "statistics": {
            "word_count": len(words)
        }
    }


# ================= HEADER ANALYSIS ================= #

def analyze_headers(header_text):
    ip_addresses = re.findall(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', header_text)
    servers = re.findall(r'from\s+([^\s]+)', header_text, re.IGNORECASE)

    security_checks = [
        {
            "name": "SPF",
            "status": "PASS" if "spf=pass" in header_text.lower() else "FAIL",
            "safe": "spf=pass" in header_text.lower(),
            "description": "SPF validation result",
            "details": ""
        },
        {
            "name": "DKIM",
            "status": "PASS" if "dkim=pass" in header_text.lower() else "FAIL",
            "safe": "dkim=pass" in header_text.lower(),
            "description": "DKIM validation result",
            "details": ""
        },
        {
            "name": "DMARC",
            "status": "PASS" if "dmarc=pass" in header_text.lower() else "FAIL",
            "safe": "dmarc=pass" in header_text.lower(),
            "description": "DMARC validation result",
            "details": ""
        }
    ]

    passed = sum(1 for c in security_checks if c["safe"])
    total = len(security_checks)
    score = round((passed / total) * 100, 2)

    return {
        "security_checks": security_checks,
        "routing": {
            "hops": len(ip_addresses),
            "ip_addresses": ip_addresses,
            "servers": servers,
            "path": []
        },
        "metadata": {
            "raw_length": len(header_text)
        },
        "security_score": score,
        "total_checks": total,
        "passed_checks": passed
    }


# ================= HTTP SERVER ================= #

class Handler(BaseHTTPRequestHandler):

    def _set_headers(self, code=200):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.end_headers()

    def do_OPTIONS(self):
        self._set_headers()

    def do_GET(self):
        if self.path == "/api/health":
            self._set_headers()
            self.wfile.write(json.dumps({
                "status": "healthy",
                "service": "Email Security Toolkit API",
                "version": "3.0"
            }).encode())

        elif self.path == "/api/statistics":
            conn = sqlite3.connect(DB_NAME)
            c = conn.cursor()
            c.execute("SELECT * FROM statistics WHERE id=1")
            stats = c.fetchone()
            conn.close()

            self._set_headers()
            self.wfile.write(json.dumps({
                "success": True,
                "statistics": {
                    "total_spam_analyzed": stats[1],
                    "total_ham_analyzed": stats[2],
                    "total_headers_analyzed": stats[3],
                    "last_updated": stats[4]
                }
            }).encode())

        elif self.path == "/api/history/spam":
            conn = sqlite3.connect(DB_NAME)
            c = conn.cursor()
            c.execute("SELECT * FROM spam_analysis ORDER BY analyzed_at DESC LIMIT 50")
            rows = c.fetchall()
            conn.close()

            history = [{
                "id": r[0],
                "content_preview": r[2],
                "is_spam": bool(r[3]),
                "spam_probability": r[4],
                "confidence": r[5],
                "analyzed_at": r[6]
            } for r in rows]

            self._set_headers()
            self.wfile.write(json.dumps({
                "success": True,
                "history": history
            }).encode())

        else:
            self._set_headers(404)
            self.wfile.write(json.dumps({"error": "Not Found"}).encode())

    def do_POST(self):
        length = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(length)

        try:
            data = json.loads(body)
        except:
            self._set_headers(400)
            self.wfile.write(json.dumps({"error": "Invalid JSON"}).encode())
            return

        if self.path == "/api/analyze/spam":
            email_text = data.get("email_text", "")
            result = analyze_spam(email_text)

            conn = sqlite3.connect(DB_NAME)
            c = conn.cursor()

            email_hash = hashlib.md5(email_text.encode()).hexdigest()

            c.execute("""
            INSERT INTO spam_analysis (email_hash, content_preview, is_spam, spam_probability, confidence, analyzed_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """, (
                email_hash,
                email_text[:200],
                int(result["is_spam"]),
                result["spam_probability"],
                result["confidence"],
                datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            ))

            c.execute("SELECT * FROM statistics WHERE id=1")
            stats = c.fetchone()

            spam = stats[1] + (1 if result["is_spam"] else 0)
            ham = stats[2] + (0 if result["is_spam"] else 1)

            c.execute("""
            UPDATE statistics SET
            total_spam_analyzed=?,
            total_ham_analyzed=?,
            last_updated=?
            WHERE id=1
            """, (spam, ham, datetime.now().strftime("%Y-%m-%d %H:%M:%S")))

            conn.commit()
            conn.close()

            self._set_headers()
            self.wfile.write(json.dumps({"success": True, "result": result}).encode())

        elif self.path == "/api/analyze/headers":
            header_text = data.get("headers", "")
            result = analyze_headers(header_text)

            conn = sqlite3.connect(DB_NAME)
            c = conn.cursor()

            email_hash = hashlib.md5(header_text.encode()).hexdigest()

            c.execute("""
            INSERT INTO header_analysis (email_hash, analyzed_at)
            VALUES (?, ?)
            """, (
                email_hash,
                datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            ))

            c.execute("SELECT total_headers_analyzed FROM statistics WHERE id=1")
            total = c.fetchone()[0] + 1

            c.execute("""
            UPDATE statistics SET
            total_headers_analyzed=?,
            last_updated=?
            WHERE id=1
            """, (total, datetime.now().strftime("%Y-%m-%d %H:%M:%S")))

            conn.commit()
            conn.close()

            self._set_headers()
            self.wfile.write(json.dumps({"success": True, "result": result}).encode())

        else:
            self._set_headers(404)
            self.wfile.write(json.dumps({"error": "Not Found"}).encode())


# ================= RUN ================= #

if __name__ == "__main__":
    init_db()
    server = HTTPServer(("localhost", 8000), Handler)
    print("🚀 Backend running at http://localhost:8000")
    server.serve_forever()
