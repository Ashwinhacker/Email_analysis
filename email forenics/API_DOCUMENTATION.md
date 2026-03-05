# Email Security Toolkit Backend API Documentation

## 🚀 Quick Start

### Installation & Setup

```bash
# No installation required! Uses Python built-in libraries
python3 backend_server.py
```

The server will start on `http://localhost:8000`

---

## 📡 API Endpoints

### 1. **Analyze Spam (POST)**

**Endpoint:** `/api/analyze/spam`

**Description:** Analyze email content using Machine Learning Naive Bayes classifier

**Request Body:**
```json
{
  "email_text": "Your email content here..."
}
```

**Response:**
```json
{
  "success": true,
  "result": {
    "is_spam": true,
    "spam_probability": 85.67,
    "confidence": 71.34,
    "spam_features": [
      {
        "word": "free",
        "weight": 0.85
      }
    ],
    "ham_features": [],
    "patterns": {
      "has_all_caps": true,
      "has_multiple_exclamations": true,
      "has_money_symbols": true,
      "has_links": false,
      "high_caps_ratio": false
    },
    "statistics": {
      "word_count": 45,
      "url_count": 0,
      "caps_ratio": 12.5
    }
  }
}
```

**Example cURL:**
```bash
curl -X POST http://localhost:8000/api/analyze/spam \
  -H "Content-Type: application/json" \
  -d '{"email_text": "FREE MONEY! Click here NOW!!!"}'
```

---

### 2. **Analyze Headers (POST)**

**Endpoint:** `/api/analyze/headers`

**Description:** Perform security analysis on email headers (SPF, DKIM, DMARC, routing)

**Request Body:**
```json
{
  "headers": "From: sender@example.com\nTo: recipient@example.com\n..."
}
```

**Response:**
```json
{
  "success": true,
  "result": {
    "headers": {
      "From": "sender@example.com",
      "To": "recipient@example.com",
      "Subject": "Test Email"
    },
    "security_checks": [
      {
        "name": "SPF (Sender Policy Framework)",
        "status": "PASS",
        "safe": true,
        "description": "Sender is authorized by domain",
        "details": "pass (google.com: domain of sender@example.com)"
      }
    ],
    "routing": {
      "hops": 3,
      "ip_addresses": ["192.168.1.1", "10.0.0.1"],
      "servers": ["mail.example.com", "mx.google.com"],
      "path": ["..."]
    },
    "metadata": {
      "from": "sender@example.com",
      "to": "recipient@example.com",
      "subject": "Test Email",
      "date": "Thu, 12 Feb 2026 10:30:00 +0000"
    },
    "security_score": 85.5,
    "total_checks": 4,
    "passed_checks": 3
  }
}
```

**Example cURL:**
```bash
curl -X POST http://localhost:8000/api/analyze/headers \
  -H "Content-Type: application/json" \
  -d '{"headers": "From: test@example.com\nSubject: Test"}'
```

---

### 3. **Train Model (POST)**

**Endpoint:** `/api/train`

**Description:** Train the spam filter with user feedback (add new words to training data)

**Request Body:**
```json
{
  "word": "promotion",
  "is_spam": true
}
```

**Response:**
```json
{
  "success": true,
  "message": "Model trained successfully"
}
```

**Example cURL:**
```bash
curl -X POST http://localhost:8000/api/train \
  -H "Content-Type: application/json" \
  -d '{"word": "promotion", "is_spam": true}'
```

---

### 4. **Get Statistics (GET)**

**Endpoint:** `/api/statistics`

**Description:** Retrieve overall analysis statistics

**Response:**
```json
{
  "success": true,
  "statistics": {
    "total_spam_analyzed": 145,
    "total_ham_analyzed": 89,
    "total_headers_analyzed": 67,
    "last_updated": "2026-02-12 10:30:00"
  }
}
```

**Example cURL:**
```bash
curl http://localhost:8000/api/statistics
```

---

### 5. **Get Spam History (GET)**

**Endpoint:** `/api/history/spam`

**Description:** Get recent spam analysis history (last 50 records)

**Response:**
```json
{
  "success": true,
  "history": [
    {
      "id": 1,
      "email_hash": "abc123...",
      "content_preview": "FREE MONEY! Click here...",
      "is_spam": true,
      "spam_probability": 92.5,
      "confidence": 85.0,
      "analyzed_at": "2026-02-12 10:30:00"
    }
  ]
}
```

---

### 6. **Get Header Analysis History (GET)**

**Endpoint:** `/api/history/headers`

**Description:** Get recent header analysis history (last 50 records)

**Response:**
```json
{
  "success": true,
  "history": [
    {
      "id": 1,
      "email_hash": "xyz789...",
      "analyzed_at": "2026-02-12 10:30:00"
    }
  ]
}
```

---

### 7. **Health Check (GET)**

**Endpoint:** `/api/health`

**Description:** Check if the API server is running

**Response:**
```json
{
  "status": "healthy",
  "service": "Email Security Toolkit API",
  "version": "1.0.0"
}
```

---

## 🗄️ Database Schema

### Tables

**1. spam_analysis**
- `id` - Primary key
- `email_hash` - MD5 hash of email content
- `content` - Email content (first 500 chars)
- `is_spam` - Boolean
- `spam_probability` - Float (0-100)
- `confidence` - Float (0-100)
- `features` - JSON string
- `analyzed_at` - Timestamp

**2. header_analysis**
- `id` - Primary key
- `email_hash` - MD5 hash of headers
- `headers` - JSON string
- `security_checks` - JSON string
- `routing_info` - JSON string
- `analyzed_at` - Timestamp

**3. spam_words**
- `word` - Primary key
- `spam_weight` - Float (0-1)
- `ham_weight` - Float (0-1)
- `occurrences` - Integer

**4. statistics**
- `id` - Primary key
- `total_spam_analyzed` - Integer
- `total_ham_analyzed` - Integer
- `total_headers_analyzed` - Integer
- `last_updated` - Timestamp

---

## 🔧 Features

### Machine Learning Spam Filter
- ✅ **Naive Bayes Classifier** - Probabilistic classification
- ✅ **Pre-trained Database** - 50+ spam/ham words
- ✅ **Pattern Detection** - ALL CAPS, punctuation, symbols
- ✅ **Feature Extraction** - Word frequency, URLs, capitalization
- ✅ **Continuous Learning** - Train with new data via API

### Email Header Analyzer
- ✅ **SPF Validation** - Sender Policy Framework checks
- ✅ **DKIM Verification** - Digital signature validation
- ✅ **DMARC Compliance** - Domain authentication
- ✅ **Spoofing Detection** - From/Return-Path mismatch
- ✅ **Routing Analysis** - Track email path and hops
- ✅ **IP Extraction** - Identify all IP addresses
- ✅ **Security Scoring** - Overall security percentage

### Database Storage
- ✅ **SQLite Database** - Persistent storage
- ✅ **Analysis History** - Track all analyses
- ✅ **Training Data** - Store word weights
- ✅ **Statistics** - Real-time metrics

---

## 🧪 Testing Examples

### Test Spam Email
```bash
curl -X POST http://localhost:8000/api/analyze/spam \
  -H "Content-Type: application/json" \
  -d '{
    "email_text": "CONGRATULATIONS!!! You won $1,000,000 CASH! Click HERE to claim your FREE prize NOW!!!"
  }'
```

### Test Legitimate Email
```bash
curl -X POST http://localhost:8000/api/analyze/spam \
  -H "Content-Type: application/json" \
  -d '{
    "email_text": "Hi team, please review the attached project report. Meeting scheduled for tomorrow at 2 PM. Thanks!"
  }'
```

### Test Header Analysis
```bash
curl -X POST http://localhost:8000/api/analyze/headers \
  -H "Content-Type: application/json" \
  -d '{
    "headers": "From: john@example.com\nTo: jane@company.com\nSubject: Project Update\nReceived-SPF: pass\nAuthentication-Results: dkim=pass; spf=pass; dmarc=pass"
  }'
```

---

## 🚨 Error Handling

All endpoints return appropriate HTTP status codes:

- **200** - Success
- **400** - Bad Request (invalid JSON or missing parameters)
- **404** - Endpoint not found
- **500** - Internal server error

Error response format:
```json
{
  "error": "Error message description"
}
```

---

## 🔒 Security Features

1. **CORS Enabled** - Cross-Origin Resource Sharing for web apps
2. **Input Validation** - All inputs are validated and sanitized
3. **SQL Injection Protected** - Parameterized queries
4. **Hash Storage** - Email content hashed for privacy
5. **Limited Storage** - Only first 500 chars of emails stored

---

## 📊 Performance

- **Response Time:** < 100ms for spam analysis
- **Response Time:** < 200ms for header analysis
- **Database:** SQLite (suitable for 100k+ records)
- **Concurrent Requests:** Supports multiple simultaneous requests

---

## 🛠️ Development

### Running in Development Mode
```bash
python3 backend_server.py
```

### Accessing the Database
```bash
sqlite3 email_security.db
```

### View Statistics
```sql
SELECT * FROM statistics;
```

### View Recent Analysis
```sql
SELECT * FROM spam_analysis ORDER BY analyzed_at DESC LIMIT 10;
```

---

## 📝 License

MIT License - Open source cybersecurity education project

---

## 🤝 Contributing

This is a standalone educational project. Feel free to extend it with:
- More ML algorithms (SVM, Random Forest)
- Advanced NLP features
- Real-time threat intelligence integration
- Web UI improvements

---

**Built with Python 3 | SQLite | Machine Learning**
