#!/usr/bin/env python3
"""
Installation script for Database Forensic Analysis Tool
Sets up the tool and checks dependencies.
"""

import os
import sys
import subprocess
import platform
from pathlib import Path

def check_python_version():
    """Check if Python version is compatible."""
    version = sys.version_info
    if version.major < 3 or (version.major == 3 and version.minor < 7):
        print("Error: Python 3.7 or higher is required.")
        print(f"Current version: {version.major}.{version.minor}.{version.micro}")
        return False
    print(f"✓ Python version: {version.major}.{version.minor}.{version.micro}")
    return True

def check_dependencies():
    """Check if required dependencies are available."""
    required_modules = [
        'sqlite3', 'hashlib', 'struct', 'datetime', 'json', 
        'argparse', 'pathlib', 'typing', 'dataclasses', 
        'collections', 're', 'os', 'sys'
    ]
    
    missing_modules = []
    for module in required_modules:
        try:
            __import__(module)
            print(f"✓ {module}")
        except ImportError:
            missing_modules.append(module)
            print(f"✗ {module} - Missing")
    
    if missing_modules:
        print(f"\nError: Missing required modules: {', '.join(missing_modules)}")
        return False
    
    return True

def check_optional_dependencies():
    """Check optional dependencies for enhanced functionality."""
    optional_modules = {
        'psycopg2': 'PostgreSQL support',
        'pymysql': 'MySQL support',
        'pyodbc': 'SQL Server support',
        'cx_Oracle': 'Oracle support',
        'python-magic': 'Enhanced file type detection',
        'pillow': 'Image analysis',
        'cryptography': 'Encryption/decryption'
    }
    
    print("\nOptional dependencies:")
    for module, description in optional_modules.items():
        try:
            __import__(module)
            print(f"✓ {module} - {description}")
        except ImportError:
            print(f"✗ {module} - {description} (not installed)")

def create_directories():
    """Create necessary directories."""
    directories = ['forensic_results', 'test_results', 'demo_results']
    
    for directory in directories:
        Path(directory).mkdir(exist_ok=True)
        print(f"✓ Created directory: {directory}")

def test_installation():
    """Test the installation by running a simple analysis."""
    print("\nTesting installation...")
    
    try:
        # Import the main module
        from db_forensic_analyzer import DatabaseForensicAnalyzer
        print("✓ Main module imported successfully")
        
        # Test basic functionality
        analyzer = DatabaseForensicAnalyzer("nonexistent.db")
        print("✓ Analyzer class instantiated successfully")
        
        return True
        
    except Exception as e:
        print(f"✗ Installation test failed: {e}")
        return False

def show_usage_examples():
    """Show usage examples."""
    print("\n" + "="*60)
    print("USAGE EXAMPLES")
    print("="*60)
    
    print("\n1. Basic analysis:")
    print("   python db_forensic_analyzer.py database.db")
    
    print("\n2. Analysis with custom output directory:")
    print("   python db_forensic_analyzer.py database.db -o /path/to/output")
    
    print("\n3. Analysis with verbose output:")
    print("   python db_forensic_analyzer.py database.db -v")
    
    print("\n4. Run test analysis:")
    print("   python test_analyzer.py")
    
    print("\n5. Run comprehensive example:")
    print("   python example_usage.py")
    
    print("\n6. Run demo:")
    print("   python demo.py database.db")

def main():
    """Main installation function."""
    print("="*60)
    print("DATABASE FORENSIC ANALYSIS TOOL - INSTALLATION")
    print("="*60)
    
    # Check Python version
    if not check_python_version():
        sys.exit(1)
    
    # Check dependencies
    print("\nChecking required dependencies:")
    if not check_dependencies():
        print("\nPlease install missing dependencies and try again.")
        sys.exit(1)
    
    # Check optional dependencies
    check_optional_dependencies()
    
    # Create directories
    print("\nCreating directories:")
    create_directories()
    
    # Test installation
    if not test_installation():
        print("\nInstallation test failed. Please check the error messages above.")
        sys.exit(1)
    
    print("\n" + "="*60)
    print("INSTALLATION COMPLETE")
    print("="*60)
    print("The Database Forensic Analysis Tool has been successfully installed!")
    
    # Show usage examples
    show_usage_examples()
    
    print("\nFor more information, see README.md")

if __name__ == "__main__":
    main()
