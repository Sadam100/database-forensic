#!/usr/bin/env python3
"""
Example usage of Database Forensic Analysis Tool
Demonstrates various analysis scenarios and features.
"""

import sqlite3
import tempfile
import os
import datetime
from pathlib import Path
from db_forensic_analyzer import DatabaseForensicAnalyzer

def create_forensic_test_database():
    """Create a comprehensive test database for forensic analysis."""
    
    # Create temporary database
    temp_file = tempfile.NamedTemporaryFile(suffix='.db', delete=False)
    temp_file.close()
    
    conn = sqlite3.connect(temp_file.name)
    cursor = conn.cursor()
    
    # Create tables with various temporal data patterns
    cursor.execute('''
        CREATE TABLE user_accounts (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP,
            last_modified TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            is_active BOOLEAN DEFAULT 1,
            login_count INTEGER DEFAULT 0
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE user_sessions (
            id INTEGER PRIMARY KEY,
            user_id INTEGER,
            session_token TEXT UNIQUE,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            expires_at TIMESTAMP,
            last_activity TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            ip_address TEXT,
            user_agent TEXT,
            FOREIGN KEY (user_id) REFERENCES user_accounts (id)
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE file_uploads (
            id INTEGER PRIMARY KEY,
            user_id INTEGER,
            filename TEXT NOT NULL,
            file_path TEXT,
            file_size INTEGER,
            mime_type TEXT,
            upload_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_accessed TIMESTAMP,
            is_public BOOLEAN DEFAULT 0,
            FOREIGN KEY (user_id) REFERENCES user_accounts (id)
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE audit_trail (
            id INTEGER PRIMARY KEY,
            table_name TEXT NOT NULL,
            operation TEXT NOT NULL,
            record_id INTEGER,
            user_id INTEGER,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            old_values TEXT,
            new_values TEXT,
            ip_address TEXT,
            user_agent TEXT
        )
    ''')
    
    # Insert realistic test data
    users = [
        ('admin', 'admin@company.com', 'hash123', '2024-01-10 09:00:00', '2024-01-15 14:30:00', '2024-01-15 14:30:00', 1, 45),
        ('john_doe', 'john@company.com', 'hash456', '2024-01-11 10:15:00', '2024-01-15 16:20:00', '2024-01-15 16:20:00', 1, 23),
        ('jane_smith', 'jane@company.com', 'hash789', '2024-01-12 11:30:00', '2024-01-15 12:45:00', '2024-01-15 12:45:00', 1, 18),
        ('bob_wilson', 'bob@company.com', 'hash101', '2024-01-13 14:20:00', '2024-01-14 09:15:00', '2024-01-14 09:15:00', 0, 5),
        ('alice_brown', 'alice@company.com', 'hash202', '2024-01-14 15:45:00', '2024-01-15 17:30:00', '2024-01-15 17:30:00', 1, 12)
    ]
    
    cursor.executemany('''
        INSERT INTO user_accounts (username, email, password_hash, created_at, last_login, last_modified, is_active, login_count)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ''', users)
    
    sessions = [
        (1, 'sess_abc123', '2024-01-15 14:30:00', '2024-01-15 18:30:00', '2024-01-15 16:45:00', '192.168.1.100', 'Mozilla/5.0...'),
        (2, 'sess_def456', '2024-01-15 16:20:00', '2024-01-15 20:20:00', '2024-01-15 17:10:00', '192.168.1.101', 'Mozilla/5.0...'),
        (3, 'sess_ghi789', '2024-01-15 12:45:00', '2024-01-15 16:45:00', '2024-01-15 13:20:00', '192.168.1.102', 'Mozilla/5.0...'),
        (5, 'sess_jkl012', '2024-01-15 17:30:00', '2024-01-15 21:30:00', '2024-01-15 18:00:00', '192.168.1.103', 'Mozilla/5.0...')
    ]
    
    cursor.executemany('''
        INSERT INTO user_sessions (user_id, session_token, created_at, expires_at, last_activity, ip_address, user_agent)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    ''', sessions)
    
    files = [
        (1, 'document.pdf', '/uploads/docs/document.pdf', 1024000, 'application/pdf', '2024-01-15 14:35:00', '2024-01-15 15:20:00', 0),
        (2, 'image.jpg', '/uploads/images/image.jpg', 512000, 'image/jpeg', '2024-01-15 16:25:00', '2024-01-15 16:30:00', 1),
        (3, 'spreadsheet.xlsx', '/uploads/docs/spreadsheet.xlsx', 256000, 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', '2024-01-15 12:50:00', '2024-01-15 13:15:00', 0),
        (5, 'presentation.pptx', '/uploads/docs/presentation.pptx', 2048000, 'application/vnd.openxmlformats-officedocument.presentationml.presentation', '2024-01-15 17:35:00', '2024-01-15 17:40:00', 1)
    ]
    
    cursor.executemany('''
        INSERT INTO file_uploads (user_id, filename, file_path, file_size, mime_type, upload_time, last_accessed, is_public)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ''', files)
    
    # Insert audit trail entries
    audit_entries = [
        ('user_accounts', 'INSERT', 1, 1, '2024-01-10 09:00:00', None, '{"username": "admin", "email": "admin@company.com"}', '192.168.1.100', 'Mozilla/5.0...'),
        ('user_accounts', 'INSERT', 2, 1, '2024-01-11 10:15:00', None, '{"username": "john_doe", "email": "john@company.com"}', '192.168.1.101', 'Mozilla/5.0...'),
        ('user_accounts', 'UPDATE', 2, 2, '2024-01-15 16:20:00', '{"last_login": null}', '{"last_login": "2024-01-15 16:20:00"}', '192.168.1.101', 'Mozilla/5.0...'),
        ('user_accounts', 'DELETE', 4, 1, '2024-01-15 10:00:00', '{"username": "bob_wilson", "email": "bob@company.com"}', None, '192.168.1.100', 'Mozilla/5.0...'),
        ('file_uploads', 'INSERT', 1, 1, '2024-01-15 14:35:00', None, '{"filename": "document.pdf", "file_size": 1024000}', '192.168.1.100', 'Mozilla/5.0...'),
        ('file_uploads', 'INSERT', 2, 2, '2024-01-15 16:25:00', None, '{"filename": "image.jpg", "file_size": 512000}', '192.168.1.101', 'Mozilla/5.0...'),
        ('user_sessions', 'INSERT', 1, 1, '2024-01-15 14:30:00', None, '{"session_token": "sess_abc123", "user_id": 1}', '192.168.1.100', 'Mozilla/5.0...'),
        ('user_sessions', 'UPDATE', 1, 1, '2024-01-15 16:45:00', '{"last_activity": "2024-01-15 14:30:00"}', '{"last_activity": "2024-01-15 16:45:00"}', '192.168.1.100', 'Mozilla/5.0...')
    ]
    
    cursor.executemany('''
        INSERT INTO audit_trail (table_name, operation, record_id, user_id, timestamp, old_values, new_values, ip_address, user_agent)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ''', audit_entries)
    
    # Simulate some deleted records by creating and then deleting them
    cursor.execute('''
        INSERT INTO user_accounts (username, email, password_hash, created_at, last_login, last_modified, is_active, login_count)
        VALUES ('temp_user', 'temp@company.com', 'hash_temp', '2024-01-15 18:00:00', '2024-01-15 18:05:00', '2024-01-15 18:05:00', 1, 1)
    ''')
    
    cursor.execute('''
        INSERT INTO file_uploads (user_id, filename, file_path, file_size, mime_type, upload_time, last_accessed, is_public)
        VALUES (6, 'temp_file.txt', '/uploads/temp/temp_file.txt', 1024, 'text/plain', '2024-01-15 18:10:00', '2024-01-15 18:10:00', 0)
    ''')
    
    # Delete the temporary records
    cursor.execute('DELETE FROM user_accounts WHERE username = "temp_user"')
    cursor.execute('DELETE FROM file_uploads WHERE filename = "temp_file.txt"')
    
    conn.commit()
    conn.close()
    
    return temp_file.name

def run_forensic_analysis(db_file: str):
    """Run comprehensive forensic analysis."""
    
    print("="*80)
    print("COMPREHENSIVE DATABASE FORENSIC ANALYSIS")
    print("="*80)
    print(f"Database: {db_file}")
    print(f"Analysis started: {datetime.datetime.now()}")
    print()
    
    try:
        # Initialize analyzer
        analyzer = DatabaseForensicAnalyzer(db_file)
        
        # Perform analysis
        print("Phase 1: Database Type Detection and Metadata Extraction")
        print("-" * 60)
        metadata = analyzer.analyze()
        
        print(f"[OK] Database Type: {metadata.db_type}")
        print(f"[OK] File Size: {metadata.file_size:,} bytes")
        print(f"[OK] Creation Time: {metadata.creation_time}")
        print(f"[OK] Modification Time: {metadata.modification_time}")
        print(f"[OK] MD5 Checksum: {metadata.checksum_md5}")
        print(f"[OK] SHA256 Checksum: {metadata.checksum_sha256}")
        print(f"[OK] Table Count: {metadata.table_count}")
        print(f"[OK] Record Count: {metadata.record_count}")
        
        print(f"\nPhase 2: Temporal Data Extraction")
        print("-" * 60)
        print(f"[OK] Temporal Records Found: {len(analyzer.temporal_records)}")
        
        if analyzer.temporal_records:
            print("\nSample temporal records:")
            for i, record in enumerate(analyzer.temporal_records[:5]):
                print(f"  {i+1}. Table: {record.table_name}")
                print(f"     Time: {record.timestamp}")
                print(f"     Operation: {record.operation}")
                print(f"     Data: {str(record.data)[:80]}...")
                print()
        
        print(f"\nPhase 3: Deleted Record Recovery")
        print("-" * 60)
        print(f"[OK] Deleted Records Found: {len(analyzer.deleted_records)}")
        
        if analyzer.deleted_records:
            print("\nSample deleted records:")
            for i, record in enumerate(analyzer.deleted_records[:3]):
                print(f"  {i+1}. Table: {record.table_name}")
                print(f"     Time: {record.timestamp}")
                print(f"     Operation: {record.operation}")
                print(f"     Data: {str(record.data)[:80]}...")
                print()
        
        print(f"\nPhase 4: Forensic Timeline Generation")
        print("-" * 60)
        timeline = analyzer.generate_timeline()
        print(f"[OK] Timeline Entries: {len(timeline)}")
        
        if timeline:
            print("\nSample timeline entries:")
            for i, entry in enumerate(timeline[:5]):
                print(f"  {i+1}. Time: {entry['timestamp']}")
                print(f"     Activities: {entry['activity_count']}")
                for j, activity in enumerate(entry['activities'][:2]):
                    print(f"       {j+1}. {activity['table']} - {activity['operation']} - {activity['record_id']}")
                print()
        
        print(f"\nPhase 5: Results Export")
        print("-" * 60)
        output_path = analyzer.export_results("forensic_analysis_results")
        print(f"[OK] Results exported to: {output_path}")
        
        # Show exported files
        print("\nExported files:")
        for file in sorted(output_path.iterdir()):
            if file.is_file():
                size = file.stat().st_size
                print(f"  - {file.name} ({size:,} bytes)")
        
        print(f"\nPhase 6: Analysis Summary")
        print("-" * 60)
        print(f"[OK] Total temporal records: {len(analyzer.temporal_records)}")
        print(f"[OK] Total deleted records: {len(analyzer.deleted_records)}")
        print(f"[OK] Timeline entries: {len(timeline)}")
        print(f"[OK] Analysis completed: {datetime.datetime.now()}")
        
        print("\n" + "="*80)
        print("FORENSIC ANALYSIS COMPLETE")
        print("="*80)
        
        return output_path
        
    except Exception as e:
        print(f"Error during analysis: {e}")
        import traceback
        traceback.print_exc()
        return None

def main():
    """Main function."""
    print("Creating forensic test database...")
    db_file = create_forensic_test_database()
    
    try:
        print(f"Test database created: {db_file}")
        print()
        
        # Run forensic analysis
        results_path = run_forensic_analysis(db_file)
        
        if results_path:
            print(f"\nForensic analysis completed successfully!")
            print(f"Results are available in: {results_path}")
        else:
            print("\nForensic analysis failed!")
            
    finally:
        # Clean up
        try:
            os.unlink(db_file)
            print(f"\nCleaned up test database: {db_file}")
        except:
            pass

if __name__ == "__main__":
    main()
