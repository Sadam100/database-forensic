#!/usr/bin/env python3
"""
Create a simple test database for command-line testing.
"""

import sqlite3
import os

def create_test_database():
    """Create a simple test database."""
    db_file = "test_database.db"
    
    # Remove existing file if it exists
    if os.path.exists(db_file):
        os.remove(db_file)
    
    conn = sqlite3.connect(db_file)
    cursor = conn.cursor()
    
    # Create tables
    cursor.execute('''
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT,
            email TEXT,
            phone TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE messages (
            id INTEGER PRIMARY KEY,
            user_id INTEGER,
            message TEXT,
            url TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    ''')
    
    # Insert test data
    users_data = [
        ('admin', 'admin@company.com', '555-123-4567', '2024-01-15 10:00:00'),
        ('john', 'john@example.com', '555-987-6543', '2024-01-15 11:00:00'),
        ('jane', 'jane@test.org', '555-456-7890', '2024-01-15 12:00:00')
    ]
    
    cursor.executemany('''
        INSERT INTO users (username, email, phone, created_at)
        VALUES (?, ?, ?, ?)
    ''', users_data)
    
    messages_data = [
        (1, 'Check out https://www.example.com for more info', 'https://www.example.com', '2024-01-15 10:30:00'),
        (2, 'Contact me at john@example.com or call 555-987-6543', 'https://contact.example.com', '2024-01-15 11:30:00'),
        (3, 'Visit http://test.org for details', 'http://test.org', '2024-01-15 12:30:00')
    ]
    
    cursor.executemany('''
        INSERT INTO messages (user_id, message, url, created_at)
        VALUES (?, ?, ?, ?)
    ''', messages_data)
    
    conn.commit()
    conn.close()
    
    print(f"Test database created: {db_file}")
    return db_file

if __name__ == "__main__":
    create_test_database()
