#!/usr/bin/env python3
"""
Email Security Toolkit Backend API
Complete REST API for spam filtering and email header analysis
"""

from http.server import HTTPServer, BaseHTTPRequestHandler
import json
import sqlite3
import re
import math
from datetime import datetime
from urllib.parse import parse_qs, urlparse
import hashlib
import base64

# Database setup
DB_NAME = 'email_security.db'

def init_database():
    """Initialize SQLite database with tables"""
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    
    # Spam analysis history table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS spam_analysis (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email_hash TEXT UNIQUE,
            content TEXT,
            is_spam BOOLEAN,
            spam_probability REAL,
            confidence REAL,
            features TEXT,
            analyzed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # Header analysis history table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS header_analysis (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email_hash TEXT UNIQUE,
            headers TEXT,
            security_checks TEXT,
            routing_info TEXT,
            analyzed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # Spam words training data
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS spam_words (
            word TEXT PRIMARY KEY,
            spam_weight REAL,
            ham_weight REAL,
            occurrences INTEGER DEFAULT 1
        )
    ''')
    
    # Statistics table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS statistics (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            total_spam_analyzed INTEGER DEFAULT 0,
            total_ham_analyzed INTEGER DEFAULT 0,
            total_headers_analyzed INTEGER DEFAULT 0,
            last_updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    # Initialize statistics if not exists
    cursor.execute('SELECT COUNT(*) FROM statistics')
    if cursor.fetchone()[0] == 0:
        cursor.execute('INSERT INTO statistics (total_spam_analyzed, total_ham_analyzed, total_headers_analyzed) VALUES (0, 0, 0)')
    
    # Pre-populate spam words if table is empty
    cursor.execute('SELECT COUNT(*) FROM spam_words')
    if cursor.fetchone()[0] == 0:
        spam_words_data = [
            ('free', 0.85, 0.1), ('win', 0.8, 0.1), ('winner', 0.85, 0.05),
            ('cash', 0.75, 0.15), ('prize', 0.8, 0.1), ('urgent', 0.7, 0.2),
            ('act', 0.65, 0.25), ('now', 0.6, 0.3), ('limited', 0.7, 0.15),
            ('offer', 0.7, 0.2), ('click', 0.75, 0.15), ('here', 0.6, 0.3),
            ('buy', 0.65, 0.25), ('order', 0.6, 0.3), ('discount', 0.65, 0.2),
            ('guarantee', 0.7, 0.15), ('money', 0.65, 0.2), ('million', 0.8, 0.05),
            ('congratulations', 0.8, 0.1), ('selected', 0.75, 0.15),
            ('claim', 0.8, 0.1), ('viagra', 0.95, 0.01), ('pills', 0.85, 0.05),
            ('pharmacy', 0.8, 0.1), ('weight', 0.65, 0.25), ('loss', 0.65, 0.25),
            ('credit', 0.65, 0.25), ('loan', 0.7, 0.2), ('debt', 0.65, 0.25),
            ('cheap', 0.7, 0.2), ('save', 0.55, 0.35), ('bonus', 0.65, 0.25),
            ('earn', 0.6, 0.3), ('income', 0.65, 0.25), ('call', 0.55, 0.35),
            ('subscribe', 0.6, 0.3), ('meeting', 0.1, 0.75), ('schedule', 0.1, 0.75),
            ('report', 0.1, 0.75), ('project', 0.1, 0.8), ('team', 0.1, 0.75),
            ('update', 0.15, 0.7), ('please', 0.2, 0.65), ('thanks', 0.1, 0.75),
            ('regards', 0.1, 0.8), ('attached', 0.1, 0.75), ('review', 0.15, 0.75),
            ('feedback', 0.15, 0.75), ('question', 0.2, 0.7), ('information', 0.2, 0.65),
            ('document', 0.1, 0.75), ('file', 0.15, 0.7)
        ]
        cursor.executemany('INSERT INTO spam_words (word, spam_weight, ham_weight) VALUES (?, ?, ?)', spam_words_data)
    
    conn.commit()
    conn.close()
    print("✅ Database initialized successfully")


class SpamFilterML:
    """Machine Learning Spam Filter using Naive Bayes"""
    
    def __init__(self):
        self.conn = sqlite3.connect(DB_NAME)
        self.load_training_data()
    
    def load_training_data(self):
        """Load spam/ham word weights from database"""
        cursor = self.conn.cursor()
        cursor.execute('SELECT word, spam_weight, ham_weight FROM spam_words')
        
        self.spam_words = {}
        self.ham_words = {}
        
        for word, spam_weight, ham_weight in cursor.fetchall():
            self.spam_words[word] = spam_weight
            self.ham_words[word] = ham_weight
    
    def extract_features(self, text):
        """Extract features from email text"""
        words = re.findall(r'\b\w+\b|[!?]+|[^\w\s]', text.lower())
        
        features = {
            'words': words,
            'word_count': len(words),
            'has_all_caps': bool(re.search(r'[A-Z]{5,}', text)),
            'exclamation_count': text.count('!'),
            'question_count': text.count('?'),
            'dollar_signs': text.count('$') + text.count('€') + text.count('£'),
            'url_count': len(re.findall(r'https?://', text)),
            'email_count': len(re.findall(r'\b[\w.-]+@[\w.-]+\.\w+\b', text)),
            'number_count': len(re.findall(r'\b\d+\b', text)),
            'caps_ratio': sum(1 for c in text if c.isupper()) / max(len(text), 1)
        }
        
        return features
    
    def calculate_spam_score(self, features):
        """Calculate spam probability using Naive Bayes"""
        words = features['words']
        
        spam_score = 0
        ham_score = 0
        spam_features = []
        ham_features = []
        
        # Word-based scoring
        for word in words:
            if word in self.spam_words:
                weight = self.spam_words[word]
                spam_score += weight
                spam_features.append({'word': word, 'weight': weight})
            
            if word in self.ham_words:
                weight = self.ham_words[word]
                ham_score += weight
                ham_features.append({'word': word, 'weight': weight})
        
        # Pattern-based scoring
        if features['has_all_caps']:
            spam_score += 0.5
        if features['exclamation_count'] >= 3:
            spam_score += 0.5
        if features['dollar_signs'] > 0:
            spam_score += 0.3 * features['dollar_signs']
        if features['url_count'] > 2:
            spam_score += 0.4
        if features['caps_ratio'] > 0.3:
            spam_score += 0.3
        
        # Calculate probability
        total_score = spam_score + ham_score
        if total_score == 0:
            spam_probability = 50.0
        else:
            spam_probability = (spam_score / total_score) * 100
        
        confidence = abs(spam_probability - 50) * 2
        
        return {
            'is_spam': spam_probability > 55,
            'spam_probability': round(spam_probability, 2),
            'confidence': round(confidence, 2),
            'spam_features': sorted(spam_features, key=lambda x: x['weight'], reverse=True)[:10],
            'ham_features': sorted(ham_features, key=lambda x: x['weight'], reverse=True)[:10],
            'patterns': {
                'has_all_caps': features['has_all_caps'],
                'has_multiple_exclamations': features['exclamation_count'] >= 2,
                'has_money_symbols': features['dollar_signs'] > 0,
                'has_links': features['url_count'] > 0,
                'high_caps_ratio': features['caps_ratio'] > 0.3
            },
            'statistics': {
                'word_count': features['word_count'],
                'url_count': features['url_count'],
                'caps_ratio': round(features['caps_ratio'] * 100, 2)
            }
        }
    
    def analyze(self, email_text):
        """Analyze email and return spam classification"""
        features = self.extract_features(email_text)
        result = self.calculate_spam_score(features)
        
        # Save to database
        email_hash = hashlib.md5(email_text.encode()).hexdigest()
        cursor = self.conn.cursor()
        
        try:
            cursor.execute('''
                INSERT OR REPLACE INTO spam_analysis 
                (email_hash, content, is_spam, spam_probability, confidence, features)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (
                email_hash,
                email_text[:500],  # Store first 500 chars
                result['is_spam'],
                result['spam_probability'],
                result['confidence'],
                json.dumps({'spam_features': result['spam_features'], 'ham_features': result['ham_features']})
            ))
            
            # Update statistics
            if result['is_spam']:
                cursor.execute('UPDATE statistics SET total_spam_analyzed = total_spam_analyzed + 1')
            else:
                cursor.execute('UPDATE statistics SET total_ham_analyzed = total_ham_analyzed + 1')
            
            self.conn.commit()
        except Exception as e:
            print(f"Database error: {e}")
        
        return result
    
    def train_word(self, word, is_spam):
        """Train the model with new word"""
        cursor = self.conn.cursor()
        
        if is_spam:
            cursor.execute('''
                INSERT INTO spam_words (word, spam_weight, ham_weight) 
                VALUES (?, 0.7, 0.1)
                ON CONFLICT(word) DO UPDATE SET 
                spam_weight = MIN(spam_weight + 0.05, 0.95),
                occurrences = occurrences + 1
            ''', (word.lower(),))
        else:
            cursor.execute('''
                INSERT INTO spam_words (word, spam_weight, ham_weight) 
                VALUES (?, 0.1, 0.7)
                ON CONFLICT(word) DO UPDATE SET 
                ham_weight = MIN(ham_weight + 0.05, 0.95),
                occurrences = occurrences + 1
            ''', (word.lower(),))
        
        self.conn.commit()
        self.load_training_data()  # Reload training data


class HeaderAnalyzer:
    """Email Header Security Analyzer"""
    
    def __init__(self):
        self.conn = sqlite3.connect(DB_NAME)
    
    def parse_headers(self, header_text):
        """Parse email headers into dictionary"""
        headers = {}
        current_key = None
        current_value = []
        
        for line in header_text.split('\n'):
            if ':' in line and not line.startswith(' ') and not line.startswith('\t'):
                if current_key:
                    headers[current_key] = ' '.join(current_value).strip()
                
                key, value = line.split(':', 1)
                current_key = key.strip()
                current_value = [value.strip()]
            elif current_key and (line.startswith(' ') or line.startswith('\t')):
                current_value.append(line.strip())
        
        if current_key:
            headers[current_key] = ' '.join(current_value).strip()
        
        return headers
    
    def check_security(self, headers):
        """Perform security checks on headers"""
        checks = []
        
        # SPF Check
        if 'Received-SPF' in headers:
            spf_result = headers['Received-SPF'].lower()
            spf_pass = 'pass' in spf_result
            checks.append({
                'name': 'SPF (Sender Policy Framework)',
                'status': 'PASS' if spf_pass else 'FAIL',
                'safe': spf_pass,
                'description': 'Sender is authorized by domain' if spf_pass else 'Sender authorization failed',
                'details': headers['Received-SPF']
            })
        
        # DKIM Check
        if 'DKIM-Signature' in headers or 'Authentication-Results' in headers:
            auth_results = headers.get('Authentication-Results', '').lower()
            dkim_pass = 'dkim=pass' in auth_results
            checks.append({
                'name': 'DKIM (DomainKeys Identified Mail)',
                'status': 'PASS' if dkim_pass else 'FAIL',
                'safe': dkim_pass,
                'description': 'Email signature verified' if dkim_pass else 'Signature verification failed',
                'details': headers.get('DKIM-Signature', '')[:100]
            })
        
        # DMARC Check
        if 'Authentication-Results' in headers:
            auth_results = headers['Authentication-Results'].lower()
            dmarc_pass = 'dmarc=pass' in auth_results
            checks.append({
                'name': 'DMARC (Domain-based Message Authentication)',
                'status': 'PASS' if dmarc_pass else 'FAIL',
                'safe': dmarc_pass,
                'description': 'Domain policy enforced' if dmarc_pass else 'Domain policy check failed',
                'details': headers.get('Authentication-Results', '')[:100]
            })
        
        # From/Return-Path mismatch check
        from_header = headers.get('From', '')
        return_path = headers.get('Return-Path', '')
        
        if from_header and return_path:
            from_domain = re.search(r'@([\w.-]+)', from_header)
            return_domain = re.search(r'@([\w.-]+)', return_path)
            
            if from_domain and return_domain:
                domain_match = from_domain.group(1) == return_domain.group(1)
                if not domain_match:
                    checks.append({
                        'name': 'From/Return-Path Domain Match',
                        'status': 'WARNING',
                        'safe': False,
                        'description': 'From and Return-Path domains differ - possible spoofing',
                        'details': f'From: {from_domain.group(1)}, Return-Path: {return_domain.group(1)}'
                    })
        
        # Check for suspicious TLDs
        suspicious_tlds = ['.xyz', '.top', '.club', '.work', '.click', '.link']
        for tld in suspicious_tlds:
            if tld in from_header.lower():
                checks.append({
                    'name': 'Suspicious TLD Detection',
                    'status': 'WARNING',
                    'safe': False,
                    'description': f'Email from suspicious TLD: {tld}',
                    'details': from_header
                })
                break
        
        return checks
    
    def analyze_routing(self, headers):
        """Analyze email routing path"""
        received_headers = []
        
        for key, value in headers.items():
            if key.lower() == 'received':
                received_headers.append(value)
        
        # Extract IP addresses
        ip_pattern = r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b'
        all_text = ' '.join(received_headers)
        ip_addresses = list(set(re.findall(ip_pattern, all_text)))
        
        # Extract server hostnames
        server_pattern = r'from\s+([\w.-]+)'
        servers = re.findall(server_pattern, all_text.lower())
        
        return {
            'hops': len(received_headers),
            'ip_addresses': ip_addresses,
            'servers': list(set(servers))[:10],
            'path': received_headers
        }
    
    def extract_metadata(self, headers):
        """Extract important metadata"""
        metadata = {
            'from': headers.get('From', 'Unknown'),
            'to': headers.get('To', 'Unknown'),
            'subject': headers.get('Subject', 'No subject'),
            'date': headers.get('Date', 'Unknown'),
            'message_id': headers.get('Message-ID', 'Unknown'),
            'reply_to': headers.get('Reply-To', headers.get('From', 'Unknown')),
            'return_path': headers.get('Return-Path', 'Unknown'),
            'x_mailer': headers.get('X-Mailer', 'Unknown'),
            'content_type': headers.get('Content-Type', 'Unknown')
        }
        
        # Check for reply-to mismatch
        if metadata['reply_to'] != metadata['from']:
            metadata['reply_to_mismatch'] = True
        
        return metadata
    
    def analyze(self, header_text):
        """Complete header analysis"""
        headers = self.parse_headers(header_text)
        security_checks = self.check_security(headers)
        routing = self.analyze_routing(headers)
        metadata = self.extract_metadata(headers)
        
        # Calculate security score
        total_checks = len(security_checks)
        passed_checks = sum(1 for check in security_checks if check['safe'])
        security_score = (passed_checks / total_checks * 100) if total_checks > 0 else 0
        
        result = {
            'headers': headers,
            'security_checks': security_checks,
            'routing': routing,
            'metadata': metadata,
            'security_score': round(security_score, 2),
            'total_checks': total_checks,
            'passed_checks': passed_checks
        }
        
        # Save to database
        email_hash = hashlib.md5(header_text.encode()).hexdigest()
        cursor = self.conn.cursor()
        
        try:
            cursor.execute('''
                INSERT OR REPLACE INTO header_analysis 
                (email_hash, headers, security_checks, routing_info)
                VALUES (?, ?, ?, ?)
            ''', (
                email_hash,
                json.dumps(headers),
                json.dumps(security_checks),
                json.dumps(routing)
            ))
            
            cursor.execute('UPDATE statistics SET total_headers_analyzed = total_headers_analyzed + 1')
            self.conn.commit()
        except Exception as e:
            print(f"Database error: {e}")
        
        return result


class APIHandler(BaseHTTPRequestHandler):
    """HTTP Request Handler for API endpoints"""
    
    def _set_headers(self, status=200, content_type='application/json'):
        """Set response headers"""
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type')
        self.end_headers()
    
    def do_OPTIONS(self):
        """Handle CORS preflight"""
        self._set_headers()
    
    def do_GET(self):
        """Handle GET requests"""
        parsed_path = urlparse(self.path)
        path = parsed_path.path
        
        if path == '/api/statistics':
            self.get_statistics()
        elif path == '/api/history/spam':
            self.get_spam_history()
        elif path == '/api/history/headers':
            self.get_header_history()
        elif path == '/api/health':
            self.health_check()
        else:
            self._set_headers(404)
            self.wfile.write(json.dumps({'error': 'Endpoint not found'}).encode())
    
    def do_POST(self):
        """Handle POST requests"""
        content_length = int(self.headers['Content-Length'])
        post_data = self.rfile.read(content_length)
        
        try:
            data = json.loads(post_data.decode('utf-8'))
        except:
            self._set_headers(400)
            self.wfile.write(json.dumps({'error': 'Invalid JSON'}).encode())
            return
        
        parsed_path = urlparse(self.path)
        path = parsed_path.path
        
        if path == '/api/analyze/spam':
            self.analyze_spam(data)
        elif path == '/api/analyze/headers':
            self.analyze_headers(data)
        elif path == '/api/train':
            self.train_model(data)
        else:
            self._set_headers(404)
            self.wfile.write(json.dumps({'error': 'Endpoint not found'}).encode())
    
    def analyze_spam(self, data):
        """Analyze email for spam"""
        if 'email_text' not in data:
            self._set_headers(400)
            self.wfile.write(json.dumps({'error': 'email_text required'}).encode())
            return
        
        spam_filter = SpamFilterML()
        result = spam_filter.analyze(data['email_text'])
        
        self._set_headers(200)
        self.wfile.write(json.dumps({
            'success': True,
            'result': result
        }).encode())
    
    def analyze_headers(self, data):
        """Analyze email headers"""
        if 'headers' not in data:
            self._set_headers(400)
            self.wfile.write(json.dumps({'error': 'headers required'}).encode())
            return
        
        analyzer = HeaderAnalyzer()
        result = analyzer.analyze(data['headers'])
        
        self._set_headers(200)
        self.wfile.write(json.dumps({
            'success': True,
            'result': result
        }).encode())
    
    def train_model(self, data):
        """Train spam filter with feedback"""
        if 'word' not in data or 'is_spam' not in data:
            self._set_headers(400)
            self.wfile.write(json.dumps({'error': 'word and is_spam required'}).encode())
            return
        
        spam_filter = SpamFilterML()
        spam_filter.train_word(data['word'], data['is_spam'])
        
        self._set_headers(200)
        self.wfile.write(json.dumps({
            'success': True,
            'message': 'Model trained successfully'
        }).encode())
    
    def get_statistics(self):
        """Get analysis statistics"""
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        
        cursor.execute('SELECT * FROM statistics ORDER BY id DESC LIMIT 1')
        stats = cursor.fetchone()
        
        conn.close()
        
        if stats:
            self._set_headers(200)
            self.wfile.write(json.dumps({
                'success': True,
                'statistics': {
                    'total_spam_analyzed': stats[1],
                    'total_ham_analyzed': stats[2],
                    'total_headers_analyzed': stats[3],
                    'last_updated': stats[4]
                }
            }).encode())
        else:
            self._set_headers(404)
            self.wfile.write(json.dumps({'error': 'No statistics found'}).encode())
    
    def get_spam_history(self):
        """Get spam analysis history"""
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        
        cursor.execute('SELECT * FROM spam_analysis ORDER BY analyzed_at DESC LIMIT 50')
        results = cursor.fetchall()
        
        conn.close()
        
        history = []
        for row in results:
            history.append({
                'id': row[0],
                'email_hash': row[1],
                'content_preview': row[2][:100],
                'is_spam': bool(row[3]),
                'spam_probability': row[4],
                'confidence': row[5],
                'analyzed_at': row[7]
            })
        
        self._set_headers(200)
        self.wfile.write(json.dumps({
            'success': True,
            'history': history
        }).encode())
    
    def get_header_history(self):
        """Get header analysis history"""
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        
        cursor.execute('SELECT * FROM header_analysis ORDER BY analyzed_at DESC LIMIT 50')
        results = cursor.fetchall()
        
        conn.close()
        
        history = []
        for row in results:
            history.append({
                'id': row[0],
                'email_hash': row[1],
                'analyzed_at': row[4]
            })
        
        self._set_headers(200)
        self.wfile.write(json.dumps({
            'success': True,
            'history': history
        }).encode())
    
    def health_check(self):
        """Health check endpoint"""
        self._set_headers(200)
        self.wfile.write(json.dumps({
            'status': 'healthy',
            'service': 'Email Security Toolkit API',
            'version': '1.0.0'
        }).encode())
    
    def log_message(self, format, *args):
        """Custom log message"""
        print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {format % args}")


def run_server(port=8000):
    """Start the API server"""
    print("🚀 Email Security Toolkit Backend API")
    print("=" * 50)
    
    # Initialize database
    init_database()
    
    server_address = ('', port)
    httpd = HTTPServer(server_address, APIHandler)
    
    print(f"\n✅ Server running on http://localhost:{port}")
    print("\n📡 Available Endpoints:")
    print("   POST /api/analyze/spam      - Analyze email for spam")
    print("   POST /api/analyze/headers   - Analyze email headers")
    print("   POST /api/train             - Train spam filter")
    print("   GET  /api/statistics        - Get analysis statistics")
    print("   GET  /api/history/spam      - Get spam analysis history")
    print("   GET  /api/history/headers   - Get header analysis history")
    print("   GET  /api/health            - Health check")
    print("\n⚡ Press Ctrl+C to stop the server\n")
    
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n\n🛑 Shutting down server...")
        httpd.shutdown()
        print("✅ Server stopped")


if __name__ == '__main__':
    run_server(port=8000)
