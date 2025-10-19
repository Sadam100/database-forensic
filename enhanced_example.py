#!/usr/bin/env python3
"""
Enhanced Example for Database Forensic Analysis Tool
Demonstrates advanced search and reporting capabilities.
"""

import sqlite3
import tempfile
import os
import datetime
from pathlib import Path
from db_forensic_analyzer import DatabaseForensicAnalyzer
from search_filter import SearchType

def create_enhanced_test_database():
    """Create a comprehensive test database with suspicious data patterns."""
    
    # Create temporary database
    temp_file = tempfile.NamedTemporaryFile(suffix='.db', delete=False)
    temp_file.close()
    
    conn = sqlite3.connect(temp_file.name)
    cursor = conn.cursor()
    
    # Create tables with various data types
    cursor.execute('''
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            phone TEXT,
            ssn TEXT,
            credit_card TEXT,
            ip_address TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP,
            is_active BOOLEAN DEFAULT 1
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE messages (
            id INTEGER PRIMARY KEY,
            user_id INTEGER,
            message TEXT,
            url TEXT,
            ip_address TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE transactions (
            id INTEGER PRIMARY KEY,
            user_id INTEGER,
            amount REAL,
            credit_card TEXT,
            merchant TEXT,
            transaction_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE audit_log (
            id INTEGER PRIMARY KEY,
            table_name TEXT NOT NULL,
            operation TEXT NOT NULL,
            record_id INTEGER,
            user_id INTEGER,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            ip_address TEXT,
            user_agent TEXT,
            old_values TEXT,
            new_values TEXT
        )
    ''')
    
    # Insert test data with suspicious patterns
    users_data = [
        ('admin', 'admin@company.com', '+1-555-123-4567', '123-45-6789', '4111-1111-1111-1111', '192.168.1.100', '2024-01-10 09:00:00', '2024-01-15 14:30:00', 1),
        ('john_doe', 'john.doe@email.com', '(555) 987-6543', '987-65-4321', '5555-4444-3333-2222', '10.0.0.1', '2024-01-11 10:15:00', '2024-01-15 16:20:00', 1),
        ('jane_smith', 'jane.smith@example.org', '555.123.4567', '456-78-9012', '3782-822463-10005', '172.16.0.1', '2024-01-12 11:30:00', '2024-01-15 12:45:00', 1),
        ('bob_wilson', 'bob@test.net', '+1 555 999 8888', '789-01-2345', '6011-1111-1111-1117', '203.0.113.1', '2024-01-13 14:20:00', '2024-01-14 09:15:00', 0),
        ('alice_brown', 'alice@domain.com', '555-111-2222', '234-56-7890', '4000-0000-0000-0002', '198.51.100.1', '2024-01-14 15:45:00', '2024-01-15 17:30:00', 1),
        ('suspicious_user', 'hacker@evil.com', '555-666-7777', '000-00-0000', '0000-0000-0000-0000', '192.168.1.666', '2024-01-15 18:00:00', '2024-01-15 18:05:00', 1)
    ]
    
    cursor.executemany('''
        INSERT INTO users (username, email, phone, ssn, credit_card, ip_address, created_at, last_login, is_active)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', users_data)
    
    messages_data = [
        (1, 'Check out this website: https://www.example.com for more info', 'https://www.example.com', '192.168.1.100', '2024-01-15 14:35:00'),
        (2, 'Visit http://malicious-site.com for free money!', 'http://malicious-site.com', '10.0.0.1', '2024-01-15 16:25:00'),
        (3, 'Contact me at jane.smith@example.org or call 555.123.4567', 'https://contact.example.org', '172.16.0.1', '2024-01-15 12:50:00'),
        (4, 'My SSN is 789-01-2345 and credit card is 6011-1111-1111-1117', 'https://phishing-site.com', '203.0.113.1', '2024-01-15 10:00:00'),
        (5, 'Secure message: alice@domain.com', 'https://secure.example.com', '198.51.100.1', '2024-01-15 17:35:00'),
        (6, 'Evil message with malicious URL: http://evil.com/steal-data', 'http://evil.com/steal-data', '192.168.1.666', '2024-01-15 18:10:00')
    ]
    
    cursor.executemany('''
        INSERT INTO messages (user_id, message, url, ip_address, created_at)
        VALUES (?, ?, ?, ?, ?)
    ''', messages_data)
    
    transactions_data = [
        (1, 99.99, '4111-1111-1111-1111', 'Amazon', '2024-01-15 14:40:00'),
        (2, 250.50, '5555-4444-3333-2222', 'Best Buy', '2024-01-15 16:30:00'),
        (3, 75.25, '3782-822463-10005', 'Target', '2024-01-15 13:00:00'),
        (4, 1200.00, '6011-1111-1111-1117', 'Suspicious Merchant', '2024-01-15 10:15:00'),
        (5, 45.99, '4000-0000-0000-0002', 'Walmart', '2024-01-15 17:40:00'),
        (6, 9999.99, '0000-0000-0000-0000', 'Evil Corp', '2024-01-15 18:15:00')
    ]
    
    cursor.executemany('''
        INSERT INTO transactions (user_id, amount, credit_card, merchant, transaction_date)
        VALUES (?, ?, ?, ?, ?)
    ''', transactions_data)
    
    # Insert audit log entries
    audit_data = [
        ('users', 'INSERT', 1, 1, '2024-01-10 09:00:00', '192.168.1.100', 'Mozilla/5.0...', None, '{"username": "admin", "email": "admin@company.com"}'),
        ('users', 'INSERT', 2, 1, '2024-01-11 10:15:00', '10.0.0.1', 'Mozilla/5.0...', None, '{"username": "john_doe", "email": "john.doe@email.com"}'),
        ('users', 'UPDATE', 2, 2, '2024-01-15 16:20:00', '10.0.0.1', 'Mozilla/5.0...', '{"last_login": null}', '{"last_login": "2024-01-15 16:20:00"}'),
        ('users', 'DELETE', 4, 1, '2024-01-15 10:00:00', '192.168.1.100', 'Mozilla/5.0...', '{"username": "bob_wilson", "email": "bob@test.net"}', None),
        ('messages', 'INSERT', 1, 1, '2024-01-15 14:35:00', '192.168.1.100', 'Mozilla/5.0...', None, '{"message": "Check out this website: https://www.example.com"}'),
        ('transactions', 'INSERT', 1, 1, '2024-01-15 14:40:00', '192.168.1.100', 'Mozilla/5.0...', None, '{"amount": 99.99, "credit_card": "4111-1111-1111-1111"}'),
        ('users', 'INSERT', 6, 6, '2024-01-15 18:00:00', '192.168.1.666', 'Evil Browser/1.0', None, '{"username": "suspicious_user", "email": "hacker@evil.com"}')
    ]
    
    cursor.executemany('''
        INSERT INTO audit_log (table_name, operation, record_id, user_id, timestamp, ip_address, user_agent, old_values, new_values)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', audit_data)
    
    conn.commit()
    conn.close()
    
    return temp_file.name

def run_enhanced_forensic_analysis(db_file: str):
    """Run comprehensive forensic analysis with search and reporting."""
    
    print("="*80)
    print("ENHANCED DATABASE FORENSIC ANALYSIS")
    print("="*80)
    print(f"Database: {db_file}")
    print(f"Analysis started: {datetime.datetime.now()}")
    print()
    
    try:
        # Initialize analyzer
        analyzer = DatabaseForensicAnalyzer(db_file)
        
        # Phase 1: Basic Analysis
        print("Phase 1: Basic Database Analysis")
        print("-" * 40)
        metadata = analyzer.analyze()
        
        print(f"[OK] Database Type: {metadata.db_type}")
        print(f"[OK] File Size: {metadata.file_size:,} bytes")
        print(f"[OK] Tables: {metadata.table_count}")
        print(f"[OK] Records: {metadata.record_count}")
        print(f"[OK] Temporal Records: {len(analyzer.temporal_records)}")
        print(f"[OK] Deleted Records: {len(analyzer.deleted_records)}")
        
        # Phase 2: Suspicious Pattern Search
        print(f"\nPhase 2: Suspicious Pattern Detection")
        print("-" * 40)
        
        # Search for all suspicious patterns
        suspicious_results = analyzer.search_suspicious_patterns()
        print(f"[OK] Total suspicious patterns found: {len(suspicious_results)}")
        
        # Individual pattern searches
        email_results = analyzer.search_pattern("", SearchType.EMAIL)
        print(f"[OK] Email addresses found: {len(email_results)}")
        
        url_results = analyzer.search_pattern("", SearchType.URL)
        print(f"[OK] URLs found: {len(url_results)}")
        
        ip_results = analyzer.search_pattern("", SearchType.IP_ADDRESS)
        print(f"[OK] IP addresses found: {len(ip_results)}")
        
        phone_results = analyzer.search_pattern("", SearchType.PHONE)
        print(f"[OK] Phone numbers found: {len(phone_results)}")
        
        cc_results = analyzer.search_pattern("", SearchType.CREDIT_CARD)
        print(f"[OK] Credit card numbers found: {len(cc_results)}")
        
        ssn_results = analyzer.search_pattern("", SearchType.SSN)
        print(f"[OK] Social Security Numbers found: {len(ssn_results)}")
        
        # Phase 3: Keyword Search
        print(f"\nPhase 3: Keyword Search")
        print("-" * 40)
        
        # Search for specific keywords
        keywords = ['hacker', 'evil', 'malicious', 'phishing', 'steal']
        keyword_results = analyzer.search_keywords(keywords)
        print(f"[OK] Keyword matches found: {len(keyword_results)}")
        
        # Search in specific tables
        user_keywords = ['admin', 'suspicious', 'test']
        user_results = analyzer.search_keywords(user_keywords, ['users'])
        print(f"[OK] User table keyword matches: {len(user_results)}")
        
        # Phase 4: Time-based Filtering
        print(f"\nPhase 4: Time-based Analysis")
        print("-" * 40)
        
        # Filter results by time range
        start_time = datetime.datetime(2024, 1, 15, 0, 0, 0)
        end_time = datetime.datetime(2024, 1, 15, 23, 59, 59)
        
        time_filtered = analyzer.filter_results_by_time(start_time, end_time)
        print(f"[OK] Results within Jan 15, 2024: {len(time_filtered)}")
        
        # Phase 5: Table-specific Analysis
        print(f"\nPhase 5: Table-specific Analysis")
        print("-" * 40)
        
        # Analyze specific tables
        table_results = analyzer.filter_results_by_table(['users', 'messages'])
        print(f"[OK] Results from users and messages tables: {len(table_results)}")
        
        # Phase 6: Report Generation
        print(f"\nPhase 6: Forensic Report Generation")
        print("-" * 40)
        
        # Generate comprehensive forensic report
        reports = analyzer.generate_forensic_report(
            investigator_name="Detective Sarah Johnson",
            organization="Cyber Crime Investigation Unit",
            case_number="CC-2024-001",
            evidence_id="EVIDENCE-DB-001",
            output_dir="enhanced_forensic_reports"
        )
        
        print(f"[OK] Generated {len(reports)} forensic reports:")
        for report_type, report_path in reports.items():
            print(f"    - {report_type}: {report_path}")
        
        # Phase 7: Search Summary
        print(f"\nPhase 7: Search Summary")
        print("-" * 40)
        
        search_summary = analyzer.get_search_summary()
        print(f"[OK] Total searches performed: {search_summary.get('total_searches', 0)}")
        print(f"[OK] Current results count: {search_summary.get('current_results_count', 0)}")
        
        # Show sample findings
        if suspicious_results:
            print(f"\nSample Suspicious Findings:")
            for i, result in enumerate(suspicious_results[:5]):
                print(f"  {i+1}. Table: {result.table_name}, Column: {result.column_name}")
                print(f"     Value: {result.matched_value}")
                print(f"     Context: {result.context}")
                print(f"     Confidence: {result.confidence_score:.2f}")
                print()
        
        print("="*80)
        print("ENHANCED FORENSIC ANALYSIS COMPLETE")
        print("="*80)
        
        return reports
        
    except Exception as e:
        print(f"Error during enhanced analysis: {e}")
        import traceback
        traceback.print_exc()
        return None

def main():
    """Main function."""
    print("Creating enhanced test database with suspicious patterns...")
    db_file = create_enhanced_test_database()
    
    try:
        print(f"Test database created: {db_file}")
        print()
        
        # Run enhanced forensic analysis
        reports = run_enhanced_forensic_analysis(db_file)
        
        if reports:
            print(f"\nEnhanced forensic analysis completed successfully!")
            print(f"Reports are available in: enhanced_forensic_reports/")
        else:
            print("\nEnhanced forensic analysis failed!")
            
    finally:
        # Clean up
        try:
            os.unlink(db_file)
            print(f"\nCleaned up test database: {db_file}")
        except:
            pass

if __name__ == "__main__":
    main()
