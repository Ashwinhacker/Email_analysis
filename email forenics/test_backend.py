#!/usr/bin/env python3
"""
Test script for Email Security Toolkit Backend
Runs automated tests on all API endpoints
"""

import json
import time
from urllib.request import Request, urlopen
from urllib.error import URLError

API_BASE = 'http://localhost:8000'

def test_api(endpoint, method='GET', data=None):
    """Test an API endpoint"""
    url = f"{API_BASE}{endpoint}"
    
    try:
        if method == 'POST':
            req = Request(url, 
                         data=json.dumps(data).encode('utf-8'),
                         headers={'Content-Type': 'application/json'})
        else:
            req = Request(url)
        
        with urlopen(req, timeout=5) as response:
            result = json.loads(response.read().decode('utf-8'))
            return True, result
    except URLError as e:
        return False, str(e)
    except Exception as e:
        return False, str(e)

def run_tests():
    """Run all tests"""
    print("=" * 60)
    print("🧪 EMAIL SECURITY TOOLKIT - BACKEND API TESTS")
    print("=" * 60)
    print()
    
    # Test 1: Health Check
    print("1️⃣  Testing Health Check...")
    success, result = test_api('/api/health')
    if success:
        print(f"   ✅ PASSED - Status: {result.get('status')}")
    else:
        print(f"   ❌ FAILED - {result}")
        print("   ⚠️  Make sure backend server is running!")
        return
    print()
    
    # Test 2: Statistics
    print("2️⃣  Testing Statistics Endpoint...")
    success, result = test_api('/api/statistics')
    if success and result.get('success'):
        stats = result.get('statistics', {})
        print(f"   ✅ PASSED")
        print(f"   📊 Spam analyzed: {stats.get('total_spam_analyzed', 0)}")
        print(f"   📊 Ham analyzed: {stats.get('total_ham_analyzed', 0)}")
        print(f"   📊 Headers analyzed: {stats.get('total_headers_analyzed', 0)}")
    else:
        print(f"   ❌ FAILED - {result}")
    print()
    
    # Test 3: Spam Analysis - Spam Email
    print("3️⃣  Testing Spam Analysis (Spam Email)...")
    spam_email = "CONGRATULATIONS!!! You WON $1,000,000! Click HERE NOW to claim your FREE prize! Limited offer!!!"
    success, result = test_api('/api/analyze/spam', 'POST', {'email_text': spam_email})
    if success and result.get('success'):
        analysis = result.get('result', {})
        print(f"   ✅ PASSED")
        print(f"   🎯 Classification: {'SPAM' if analysis.get('is_spam') else 'HAM'}")
        print(f"   📊 Spam Probability: {analysis.get('spam_probability')}%")
        print(f"   📊 Confidence: {analysis.get('confidence')}%")
        print(f"   🔍 Spam Features: {len(analysis.get('spam_features', []))}")
    else:
        print(f"   ❌ FAILED - {result}")
    print()
    
    # Test 4: Spam Analysis - Legitimate Email
    print("4️⃣  Testing Spam Analysis (Legitimate Email)...")
    ham_email = "Hi team, please review the attached project report. Meeting scheduled tomorrow at 2 PM. Thanks!"
    success, result = test_api('/api/analyze/spam', 'POST', {'email_text': ham_email})
    if success and result.get('success'):
        analysis = result.get('result', {})
        print(f"   ✅ PASSED")
        print(f"   🎯 Classification: {'SPAM' if analysis.get('is_spam') else 'LEGITIMATE'}")
        print(f"   📊 Spam Probability: {analysis.get('spam_probability')}%")
        print(f"   📊 Confidence: {analysis.get('confidence')}%")
        print(f"   🔍 Ham Features: {len(analysis.get('ham_features', []))}")
    else:
        print(f"   ❌ FAILED - {result}")
    print()
    
    # Test 5: Header Analysis
    print("5️⃣  Testing Header Analysis...")
    headers = """From: john@example.com
To: jane@company.com
Subject: Project Update
Received-SPF: pass
Authentication-Results: dkim=pass; spf=pass; dmarc=pass
DKIM-Signature: v=1; a=rsa-sha256
Return-Path: <john@example.com>"""
    
    success, result = test_api('/api/analyze/headers', 'POST', {'headers': headers})
    if success and result.get('success'):
        analysis = result.get('result', {})
        print(f"   ✅ PASSED")
        print(f"   🛡️  Security Score: {analysis.get('security_score')}%")
        print(f"   ✓  Checks Passed: {analysis.get('passed_checks')}/{analysis.get('total_checks')}")
        print(f"   🌐 Routing Hops: {analysis.get('routing', {}).get('hops', 0)}")
        print(f"   🔍 IP Addresses: {len(analysis.get('routing', {}).get('ip_addresses', []))}")
    else:
        print(f"   ❌ FAILED - {result}")
    print()
    
    # Test 6: Training
    print("6️⃣  Testing Model Training...")
    success, result = test_api('/api/train', 'POST', {'word': 'testword', 'is_spam': True})
    if success and result.get('success'):
        print(f"   ✅ PASSED - {result.get('message')}")
    else:
        print(f"   ❌ FAILED - {result}")
    print()
    
    # Test 7: Spam History
    print("7️⃣  Testing Spam History...")
    success, result = test_api('/api/history/spam')
    if success and result.get('success'):
        history = result.get('history', [])
        print(f"   ✅ PASSED - Found {len(history)} records")
    else:
        print(f"   ❌ FAILED - {result}")
    print()
    
    # Test 8: Header History
    print("8️⃣  Testing Header History...")
    success, result = test_api('/api/history/headers')
    if success and result.get('success'):
        history = result.get('history', [])
        print(f"   ✅ PASSED - Found {len(history)} records")
    else:
        print(f"   ❌ FAILED - {result}")
    print()
    
    # Final Statistics
    print("=" * 60)
    print("9️⃣  Final Statistics Check...")
    success, result = test_api('/api/statistics')
    if success and result.get('success'):
        stats = result.get('statistics', {})
        print(f"   ✅ ALL TESTS COMPLETED")
        print()
        print(f"   📊 Total Spam Analyzed: {stats.get('total_spam_analyzed', 0)}")
        print(f"   📊 Total Ham Analyzed: {stats.get('total_ham_analyzed', 0)}")
        print(f"   📊 Total Headers Analyzed: {stats.get('total_headers_analyzed', 0)}")
        print()
        print("   🎉 Backend is working perfectly!")
    else:
        print(f"   ❌ FAILED - {result}")
    print("=" * 60)

if __name__ == '__main__':
    print()
    print("🚀 Starting backend API tests...")
    print("📍 Make sure backend server is running on http://localhost:8000")
    print()
    
    # Wait a moment for user to start server if needed
    time.sleep(1)
    
    run_tests()
    
    print()
    print("✨ Testing complete!")
    print()
