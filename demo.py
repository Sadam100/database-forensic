#!/usr/bin/env python3
"""
Demo script for Database Forensic Analysis Tool
Shows how to use the tool programmatically.
"""

import os
import sys
from pathlib import Path
from db_forensic_analyzer import DatabaseForensicAnalyzer

def demo_analysis(database_file: str):
    """Demonstrate database forensic analysis."""
    
    if not os.path.exists(database_file):
        print(f"Error: Database file '{database_file}' not found.")
        print("Please provide a valid database file path.")
        return
    
    print("="*60)
    print("DATABASE FORENSIC ANALYSIS DEMO")
    print("="*60)
    print(f"Analyzing: {database_file}")
    print()
    
    try:
        # Initialize the analyzer
        analyzer = DatabaseForensicAnalyzer(database_file)
        
        # Perform the analysis
        print("Step 1: Performing database analysis...")
        metadata = analyzer.analyze()
        
        # Display results
        print("\nStep 2: Analysis Results")
        print("-" * 40)
        print(f"Database Type: {metadata.db_type}")
        print(f"File Size: {metadata.file_size:,} bytes")
        print(f"Creation Time: {metadata.creation_time}")
        print(f"Modification Time: {metadata.modification_time}")
        print(f"MD5 Checksum: {metadata.checksum_md5}")
        print(f"SHA256 Checksum: {metadata.checksum_sha256}")
        print(f"Table Count: {metadata.table_count}")
        print(f"Record Count: {metadata.record_count}")
        
        # Show temporal data
        print(f"\nTemporal Records Found: {len(analyzer.temporal_records)}")
        if analyzer.temporal_records:
            print("Sample temporal records:")
            for i, record in enumerate(analyzer.temporal_records[:3]):
                print(f"  {i+1}. {record.table_name} - {record.timestamp} - {record.operation}")
        
        # Show deleted records
        print(f"\nDeleted Records Found: {len(analyzer.deleted_records)}")
        if analyzer.deleted_records:
            print("Sample deleted records:")
            for i, record in enumerate(analyzer.deleted_records[:3]):
                print(f"  {i+1}. {record.table_name} - {record.timestamp} - {record.operation}")
        
        # Generate timeline
        print("\nStep 3: Generating forensic timeline...")
        timeline = analyzer.generate_timeline()
        print(f"Timeline entries: {len(timeline)}")
        
        if timeline:
            print("Sample timeline entries:")
            for i, entry in enumerate(timeline[:3]):
                print(f"  {i+1}. {entry['timestamp']} - {entry['activity_count']} activities")
        
        # Export results
        print("\nStep 4: Exporting results...")
        output_path = analyzer.export_results("demo_results")
        print(f"Results exported to: {output_path}")
        
        # List exported files
        print("\nExported files:")
        for file in output_path.iterdir():
            if file.is_file():
                size = file.stat().st_size
                print(f"  - {file.name} ({size:,} bytes)")
        
        print("\n" + "="*60)
        print("ANALYSIS COMPLETE")
        print("="*60)
        
    except Exception as e:
        print(f"Error during analysis: {e}")
        import traceback
        traceback.print_exc()

def main():
    """Main function."""
    if len(sys.argv) != 2:
        print("Usage: python demo.py <database_file>")
        print("Example: python demo.py sample.db")
        sys.exit(1)
    
    database_file = sys.argv[1]
    demo_analysis(database_file)

if __name__ == "__main__":
    main()
