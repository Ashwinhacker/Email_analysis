#!/usr/bin/env python3
"""
Quick Start Script for Email Security Toolkit
Provides helpful instructions and starts the server
"""

import os
import sys
import time
import webbrowser
from pathlib import Path

def print_banner():
    """Print welcome banner"""
    print("""
╔══════════════════════════════════════════════════════════════╗
║                                                              ║
║     🛡️  EMAIL SECURITY TOOLKIT - QUICK START  🛡️             ║
║                                                              ║
║     Machine Learning Spam Filter + Header Analyzer          ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝
    """)

def check_files():
    """Check if required files exist"""
    files = {
        'backend_server.py': 'Backend API Server',
        'frontend_with_backend.html': 'Frontend Interface',
        'API_DOCUMENTATION.md': 'API Documentation'
    }
    
    missing = []
    for file, description in files.items():
        if not Path(file).exists():
            missing.append(f"  ❌ {file} ({description})")
        else:
            print(f"  ✅ {file}")
    
    if missing:
        print("\n⚠️  Missing files:")
        for m in missing:
            print(m)
        return False
    return True

def print_instructions():
    """Print usage instructions"""
    print("""
📋 QUICK START GUIDE
════════════════════

1️⃣  BACKEND IS STARTING...
   The API server will run on http://localhost:8000
   
2️⃣  OPEN THE FRONTEND:
   • Double-click: frontend_with_backend.html
   • Or drag it into your web browser
   
3️⃣  USE THE APPLICATION:
   
   🎯 SPAM FILTER:
   • Click "LOAD SPAM EXAMPLE" to see spam detection
   • Click "LOAD LEGITIMATE EXAMPLE" to see ham detection
   • Or paste your own email content
   • Click "ANALYZE WITH ML" for results
   
   📧 HEADER ANALYZER:
   • Click "LOAD EXAMPLE" to see header analysis
   • Or paste email headers from:
     Gmail: Open email → ⋮ → Show original
     Outlook: File → Properties → Internet headers
   • Click "ANALYZE HEADERS" for security checks

4️⃣  TEST THE API (Optional):
   Run: python3 test_backend.py
   
5️⃣  VIEW API DOCUMENTATION:
   Open: API_DOCUMENTATION.md
   Or visit: http://localhost:8000 in your browser

════════════════════════════════════════════════════════════════

⚡ STARTING BACKEND SERVER...
   (Press Ctrl+C to stop the server)

────────────────────────────────────────────────────────────────
""")

def main():
    """Main function"""
    print_banner()
    
    print("🔍 Checking files...")
    if not check_files():
        print("\n❌ Please ensure all files are in the current directory")
        sys.exit(1)
    
    print("\n✅ All files present!\n")
    
    print_instructions()
    
    # Import and run the backend server
    try:
        # Check if backend_server is already imported
        import backend_server
        
        # Give user time to read instructions
        time.sleep(2)
        
        # Start the server
        backend_server.run_server(port=8000)
        
    except KeyboardInterrupt:
        print("\n\n🛑 Server stopped by user")
        print("✅ Shutdown complete")
    except ImportError:
        print("\n❌ Could not import backend_server.py")
        print("   Make sure backend_server.py is in the current directory")
        sys.exit(1)
    except Exception as e:
        print(f"\n❌ Error: {e}")
        sys.exit(1)

if __name__ == '__main__':
    main()
