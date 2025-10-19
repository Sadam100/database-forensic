#!/usr/bin/env python3
"""
Test script for Database Forensic Analysis Tool
Creates a sample SQLite database and demonstrates the analysis capabilities.
"""

import sqlite3
import os
import tempfile
import datetime
from db_forensic_analyzer import DatabaseForensicAnalyzer

def create_sample_database():
    """Create a sample SQLite database for testing."""
    # Create temporary database file
    temp_file = tempfile.NamedTemporaryFile(suffix='.db', delete=False)
    temp_file.close()
    
    # Connect to database
    conn = sqlite3.connect(temp_file.name)
    cursor = conn.cursor()
    
    # Create tables with temporal data
    cursor.execute('''
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL,
            email TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP,
            is_active BOOLEAN DEFAULT 1
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE posts (
            id INTEGER PRIMARY KEY,
            user_id INTEGER,
            title TEXT NOT NULL,
            content TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE audit_log (
            id INTEGER PRIMARY KEY,
            table_name TEXT NOT NULL,
            operation TEXT NOT NULL,
            record_id INTEGER,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            old_values TEXT,
            new_values TEXT
        )
    ''')
    
    # Insert sample data
    users_data = [
        ('john_doe', 'john@example.com', '2024-01-15 10:30:00', '2024-01-15 14:20:00', 1),
        ('jane_smith', 'jane@example.com', '2024-01-15 11:15:00', '2024-01-15 16:45:00', 1),
        ('bob_wilson', 'bob@example.com', '2024-01-15 12:00:00', '2024-01-15 13:30:00', 0),
        ('alice_brown', 'alice@example.com', '2024-01-15 13:45:00', '2024-01-15 17:10:00', 1),
        ('charlie_davis', 'charlie@example.com', '2024-01-15 14:30:00', '2024-01-15 15:45:00', 1)
    ]
    
    cursor.executemany('''
        INSERT INTO users (username, email, created_at, last_login, is_active)
        VALUES (?, ?, ?, ?, ?)
    ''', users_data)
    
    posts_data = [
        (1, 'Welcome to our platform!', 'This is my first post on the platform.', '2024-01-15 10:35:00', '2024-01-15 10:35:00'),
        (1, 'Update on project status', 'The project is progressing well...', '2024-01-15 11:00:00', '2024-01-15 11:30:00'),
        (2, 'New feature announcement', 'We are excited to announce...', '2024-01-15 11:20:00', '2024-01-15 11:20:00'),
        (3, 'Technical discussion', 'Let me share some technical insights...', '2024-01-15 12:05:00', '2024-01-15 12:05:00'),
        (4, 'Community guidelines', 'Please follow these guidelines...', '2024-01-15 13:50:00', '2024-01-15 13:50:00')
    ]
    
    cursor.executemany('''
        INSERT INTO posts (user_id, title, content, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?)
    ''', posts_data)
    
    # Insert audit log entries
    audit_data = [
        ('users', 'INSERT', 1, '2024-01-15 10:30:00', None, '{"username": "john_doe", "email": "john@example.com"}'),
        ('users', 'INSERT', 2, '2024-01-15 11:15:00', None, '{"username": "jane_smith", "email": "jane@example.com"}'),
        ('posts', 'INSERT', 1, '2024-01-15 10:35:00', None, '{"title": "Welcome to our platform!", "user_id": 1}'),
        ('users', 'UPDATE', 1, '2024-01-15 14:20:00', '{"last_login": null}', '{"last_login": "2024-01-15 14:20:00"}'),
        ('posts', 'UPDATE', 1, '2024-01-15 11:30:00', '{"content": "This is my first post..."}', '{"content": "The project is progressing well..."}'),
        ('users', 'DELETE', 3, '2024-01-15 15:00:00', '{"username": "bob_wilson", "email": "bob@example.com"}', None)
    ]
    
    cursor.executemany('''
        INSERT INTO audit_log (table_name, operation, record_id, timestamp, old_values, new_values)
        VALUES (?, ?, ?, ?, ?, ?)
    ''', audit_data)
    
    # Commit and close
    conn.commit()
    conn.close()
    
    return temp_file.name

def test_analysis():
    """Test the database forensic analysis."""
    print("Creating sample database...")
    db_file = create_sample_database()
    
    try:
        print(f"Sample database created: {db_file}")
        print("Starting forensic analysis...")
        
        # Initialize analyzer
        analyzer = DatabaseForensicAnalyzer(db_file)
        
        # Perform analysis
        metadata = analyzer.analyze()
        
        # Print results
        print("\n" + "="*60)
        print("FORENSIC ANALYSIS RESULTS")
        print("="*60)
        print(f"Database Type: {metadata.db_type}")
        print(f"File Size: {metadata.file_size:,} bytes")
        print(f"Creation Time: {metadata.creation_time}")
        print(f"Modification Time: {metadata.modification_time}")
        print(f"MD5 Checksum: {metadata.checksum_md5}")
        print(f"SHA256 Checksum: {metadata.checksum_sha256}")
        print(f"Table Count: {metadata.table_count}")
        print(f"Record Count: {metadata.record_count}")
        
        print(f"\nTemporal Records Found: {len(analyzer.temporal_records)}")
        print(f"Deleted Records Found: {len(analyzer.deleted_records)}")
        
        # Show some temporal records
        if analyzer.temporal_records:
            print("\nSample Temporal Records:")
            for i, record in enumerate(analyzer.temporal_records[:3]):  # Show first 3
                print(f"  {i+1}. Table: {record.table_name}, Time: {record.timestamp}, Data: {str(record.data)[:50]}...")
        
        # Generate and show timeline
        timeline = analyzer.generate_timeline()
        print(f"\nTimeline Entries: {len(timeline)}")
        if timeline:
            print("Sample Timeline Entries:")
            for i, entry in enumerate(timeline[:3]):  # Show first 3
                print(f"  {i+1}. Time: {entry['timestamp']}, Activities: {entry['activity_count']}")
        
        # Export results
        output_path = analyzer.export_results("test_results")
        print(f"\nResults exported to: {output_path}")
        
        # List exported files
        print("\nExported Files:")
        for file in output_path.iterdir():
            if file.is_file():
                print(f"  - {file.name} ({file.stat().st_size} bytes)")
        
    finally:
        # Clean up
        try:
            os.unlink(db_file)
            print(f"\nCleaned up sample database: {db_file}")
        except:
            pass

if __name__ == "__main__":
    test_analysis()
