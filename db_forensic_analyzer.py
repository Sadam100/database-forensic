#!/usr/bin/env python3
"""
Database Forensic Analysis Tool
Analyzes database files to extract temporal and human-readable data for forensic purposes.
"""

import os
import sys
import hashlib
import sqlite3
import struct
import datetime
import json
import argparse
from pathlib import Path
from typing import Dict, List, Tuple, Optional, Any
from dataclasses import dataclass
from collections import defaultdict
import re

# Import our custom modules
try:
    from sqlite_recovery import SQLiteRecovery
except ImportError:
    print("Warning: SQLite recovery module not available. Deleted record recovery will be limited.")
    SQLiteRecovery = None

try:
    from search_filter import SearchManager, FilterCriteria, SearchType, SearchResult
    from report_generator import ReportGenerator, InvestigatorInfo, ChainOfCustody, ForensicSummary
except ImportError:
    print("Warning: Search and reporting modules not available. Advanced features will be limited.")
    SearchManager = None
    FilterCriteria = None
    SearchType = None
    SearchResult = None
    ReportGenerator = None
    InvestigatorInfo = None
    ChainOfCustody = None
    ForensicSummary = None

@dataclass
class DatabaseMetadata:
    """Container for database metadata information."""
    db_type: str
    file_size: int
    creation_time: Optional[datetime.datetime]
    modification_time: Optional[datetime.datetime]
    checksum_md5: str
    checksum_sha256: str
    schema_info: Dict[str, Any]
    table_count: int
    record_count: int

@dataclass
class TemporalRecord:
    """Container for temporal data records."""
    table_name: str
    record_id: str
    timestamp: datetime.datetime
    operation: str  # INSERT, UPDATE, DELETE
    data: Dict[str, Any]
    is_deleted: bool = False

class DatabaseTypeDetector:
    """Detects database type based on file signatures and structure."""
    
    SIGNATURES = {
        'SQLite': [b'SQLite format 3\x00'],
        'MySQL': [b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'],
        'PostgreSQL': [b'PostgreSQL'],
        'Oracle': [b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'],
        'SQL Server': [b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'],
        'Access': [b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'],
    }
    
    @classmethod
    def detect_type(cls, file_path: str) -> str:
        """Detect database type from file signature."""
        try:
            with open(file_path, 'rb') as f:
                header = f.read(1024)
                
            for db_type, signatures in cls.SIGNATURES.items():
                for signature in signatures:
                    if signature in header:
                        return db_type
                        
            # Additional checks for specific formats
            if b'SQLite' in header:
                return 'SQLite'
            elif b'PostgreSQL' in header:
                return 'PostgreSQL'
            elif b'MySQL' in header:
                return 'MySQL'
                
            return 'Unknown'
        except Exception as e:
            print(f"Error detecting database type: {e}")
            return 'Unknown'

class ChecksumValidator:
    """Handles checksum calculation and validation."""
    
    @staticmethod
    def calculate_md5(file_path: str) -> str:
        """Calculate MD5 hash of file."""
        hash_md5 = hashlib.md5()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                hash_md5.update(chunk)
        return hash_md5.hexdigest()
    
    @staticmethod
    def calculate_sha256(file_path: str) -> str:
        """Calculate SHA256 hash of file."""
        hash_sha256 = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                hash_sha256.update(chunk)
        return hash_sha256.hexdigest()

class SQLiteAnalyzer:
    """Specialized analyzer for SQLite databases."""
    
    def __init__(self, file_path: str):
        self.file_path = file_path
        self.connection = None
        
    def __enter__(self):
        self.connection = sqlite3.connect(self.file_path)
        return self
        
    def __exit__(self, exc_type, exc_val, exc_tb):
        if self.connection:
            self.connection.close()
    
    def extract_metadata(self) -> Dict[str, Any]:
        """Extract SQLite metadata including schema and table information."""
        metadata = {
            'version': None,
            'page_size': None,
            'page_count': None,
            'freelist_count': None,
            'schema_cookie': None,
            'schema_format': None,
            'tables': []
        }
        
        try:
            cursor = self.connection.cursor()
            
            # Get database info
            cursor.execute("PRAGMA database_list")
            db_info = cursor.fetchall()
            
            # Get schema information
            cursor.execute("SELECT sql FROM sqlite_master WHERE type='table'")
            tables = cursor.fetchall()
            
            for table in tables:
                table_name = table[0].split('(')[0].replace('CREATE TABLE ', '').strip()
                cursor.execute(f"PRAGMA table_info({table_name})")
                columns = cursor.fetchall()
                
                cursor.execute(f"SELECT COUNT(*) FROM {table_name}")
                row_count = cursor.fetchone()[0]
                
                metadata['tables'].append({
                    'name': table_name,
                    'columns': columns,
                    'row_count': row_count
                })
            
            # Get pragma information
            pragma_queries = [
                'PRAGMA user_version',
                'PRAGMA page_size',
                'PRAGMA page_count',
                'PRAGMA freelist_count',
                'PRAGMA schema_cookie',
                'PRAGMA schema_format'
            ]
            
            for query in pragma_queries:
                cursor.execute(query)
                result = cursor.fetchone()
                if result:
                    key = query.split(' ')[1]
                    metadata[key] = result[0]
                    
        except Exception as e:
            print(f"Error extracting SQLite metadata: {e}")
            
        return metadata
    
    def recover_deleted_records(self) -> List[TemporalRecord]:
        """Attempt to recover deleted records from SQLite pages."""
        deleted_records = []
        
        try:
            if SQLiteRecovery:
                # Use enhanced recovery module
                recovery = SQLiteRecovery(self.file_path)
                recovery.read_db_header()
                
                # Get schema info for recovery
                schema_info = self.extract_metadata()
                
                # Recover deleted records
                recovered_data = recovery.recover_deleted_records(schema_info)
                
                for record in recovered_data:
                    deleted_records.append(TemporalRecord(
                        table_name=record['table_name'],
                        record_id=str(record['row_id']),
                        timestamp=datetime.datetime.now(),  # Approximate timestamp
                        operation='DELETE',
                        data=record['data'],
                        is_deleted=True
                    ))
            else:
                # Fallback to basic approach
                cursor = self.connection.cursor()
                cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
                tables = cursor.fetchall()
                
                for table in tables:
                    table_name = table[0]
                    # Basic deleted record detection would go here
                    pass
                
        except Exception as e:
            print(f"Error recovering deleted records: {e}")
            
        return deleted_records
    
    def extract_temporal_data(self) -> List[TemporalRecord]:
        """Extract temporal data from SQLite database."""
        temporal_records = []
        
        try:
            cursor = self.connection.cursor()
            
            # Get all tables
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
            tables = cursor.fetchall()
            
            for table in tables:
                table_name = table[0]
                
                # Look for timestamp columns
                cursor.execute(f"PRAGMA table_info({table_name})")
                columns = cursor.fetchall()
                
                timestamp_columns = []
                for col in columns:
                    col_name = col[1].lower()
                    if any(keyword in col_name for keyword in ['time', 'date', 'created', 'modified', 'updated', 'timestamp']):
                        timestamp_columns.append(col[1])
                
                if timestamp_columns:
                    # Extract records with temporal data
                    cursor.execute(f"SELECT * FROM {table_name}")
                    records = cursor.fetchall()
                    
                    for i, record in enumerate(records):
                        record_data = dict(zip([col[1] for col in columns], record))
                        
                        for ts_col in timestamp_columns:
                            if record_data.get(ts_col):
                                try:
                                    # Try to parse timestamp
                                    if isinstance(record_data[ts_col], str):
                                        # Try different timestamp formats
                                        for fmt in ['%Y-%m-%d %H:%M:%S', '%Y-%m-%d', '%d/%m/%Y', '%m/%d/%Y']:
                                            try:
                                                timestamp = datetime.datetime.strptime(record_data[ts_col], fmt)
                                                break
                                            except ValueError:
                                                continue
                                    else:
                                        timestamp = datetime.datetime.fromtimestamp(record_data[ts_col])
                                    
                                    temporal_records.append(TemporalRecord(
                                        table_name=table_name,
                                        record_id=str(i),
                                        timestamp=timestamp,
                                        operation='SELECT',
                                        data=record_data
                                    ))
                                except (ValueError, TypeError):
                                    continue
                                    
        except Exception as e:
            print(f"Error extracting temporal data: {e}")
            
        return temporal_records

class DatabaseForensicAnalyzer:
    """Main forensic analysis class."""
    
    def __init__(self, file_path: str):
        self.file_path = file_path
        self.metadata = None
        self.temporal_records = []
        self.deleted_records = []
        self.search_results = []
        self.searcher = None
        self.report_generator = None
        
    def analyze(self) -> DatabaseMetadata:
        """Perform comprehensive database analysis."""
        print(f"Analyzing database: {self.file_path}")
        
        # Detect database type
        db_type = DatabaseTypeDetector.detect_type(self.file_path)
        print(f"Detected database type: {db_type}")
        
        # Calculate checksums
        print("Calculating checksums...")
        md5_hash = ChecksumValidator.calculate_md5(self.file_path)
        sha256_hash = ChecksumValidator.calculate_sha256(self.file_path)
        
        # Get file metadata
        file_stat = os.stat(self.file_path)
        creation_time = datetime.datetime.fromtimestamp(file_stat.st_ctime)
        modification_time = datetime.datetime.fromtimestamp(file_stat.st_mtime)
        
        # Extract database-specific metadata
        schema_info = {}
        table_count = 0
        record_count = 0
        
        if db_type == 'SQLite':
            with SQLiteAnalyzer(self.file_path) as analyzer:
                schema_info = analyzer.extract_metadata()
                table_count = len(schema_info.get('tables', []))
                record_count = sum(table.get('row_count', 0) for table in schema_info.get('tables', []))
                
                # Extract temporal data
                self.temporal_records = analyzer.extract_temporal_data()
                
                # Recover deleted records
                self.deleted_records = analyzer.recover_deleted_records()
        
        # Create metadata object
        self.metadata = DatabaseMetadata(
            db_type=db_type,
            file_size=file_stat.st_size,
            creation_time=creation_time,
            modification_time=modification_time,
            checksum_md5=md5_hash,
            checksum_sha256=sha256_hash,
            schema_info=schema_info,
            table_count=table_count,
            record_count=record_count
        )
        
        return self.metadata
    
    def generate_timeline(self) -> List[Dict[str, Any]]:
        """Generate forensic timeline from temporal records."""
        timeline = []
        
        # Combine all temporal records
        all_records = self.temporal_records + self.deleted_records
        
        # Sort by timestamp
        all_records.sort(key=lambda x: x.timestamp)
        
        # Group by time periods
        time_groups = defaultdict(list)
        for record in all_records:
            time_key = record.timestamp.strftime('%Y-%m-%d %H:%M')
            time_groups[time_key].append(record)
        
        # Create timeline entries
        for time_key, records in time_groups.items():
            timeline_entry = {
                'timestamp': time_key,
                'activity_count': len(records),
                'activities': []
            }
            
            for record in records:
                activity = {
                    'table': record.table_name,
                    'operation': record.operation,
                    'record_id': record.record_id,
                    'is_deleted': record.is_deleted,
                    'data_preview': str(record.data)[:100] + '...' if len(str(record.data)) > 100 else str(record.data)
                }
                timeline_entry['activities'].append(activity)
            
            timeline.append(timeline_entry)
        
        return timeline
    
    def export_results(self, output_dir: str = "forensic_results"):
        """Export analysis results to files."""
        output_path = Path(output_dir)
        output_path.mkdir(exist_ok=True)
        
        # Export metadata
        metadata_file = output_path / "metadata.json"
        with open(metadata_file, 'w') as f:
            json.dump({
                'db_type': self.metadata.db_type,
                'file_size': self.metadata.file_size,
                'creation_time': self.metadata.creation_time.isoformat() if self.metadata.creation_time else None,
                'modification_time': self.metadata.modification_time.isoformat() if self.metadata.modification_time else None,
                'checksum_md5': self.metadata.checksum_md5,
                'checksum_sha256': self.metadata.checksum_sha256,
                'table_count': self.metadata.table_count,
                'record_count': self.metadata.record_count,
                'schema_info': self.metadata.schema_info
            }, f, indent=2)
        
        # Export timeline
        timeline = self.generate_timeline()
        timeline_file = output_path / "timeline.json"
        with open(timeline_file, 'w') as f:
            json.dump(timeline, f, indent=2, default=str)
        
        # Export temporal records
        temporal_file = output_path / "temporal_records.json"
        with open(temporal_file, 'w') as f:
            json.dump([{
                'table_name': r.table_name,
                'record_id': r.record_id,
                'timestamp': r.timestamp.isoformat(),
                'operation': r.operation,
                'data': r.data,
                'is_deleted': r.is_deleted
            } for r in self.temporal_records], f, indent=2, default=str)
        
        # Export deleted records
        deleted_file = output_path / "deleted_records.json"
        with open(deleted_file, 'w') as f:
            json.dump([{
                'table_name': r.table_name,
                'record_id': r.record_id,
                'timestamp': r.timestamp.isoformat(),
                'operation': r.operation,
                'data': r.data,
                'is_deleted': r.is_deleted
            } for r in self.deleted_records], f, indent=2, default=str)
        
        print(f"Results exported to: {output_path}")
        return output_path
    
    def search_suspicious_patterns(self, table_names: Optional[List[str]] = None) -> List[SearchResult]:
        """Search for suspicious patterns in the database."""
        if not SearchManager:
            print("Warning: Search functionality not available.")
            return []
        
        if not self.searcher:
            self.searcher = SearchManager(self.file_path)
        
        print("Searching for suspicious patterns...")
        results = self.searcher.search_suspicious_patterns(table_names)
        self.search_results.extend(results)
        
        print(f"Found {len(results)} suspicious patterns")
        return results
    
    def search_keywords(self, keywords: List[str], 
                       table_names: Optional[List[str]] = None,
                       case_sensitive: bool = False) -> List[SearchResult]:
        """Search for specific keywords in the database."""
        if not SearchManager or not FilterCriteria or not SearchType:
            print("Warning: Search functionality not available.")
            return []
        
        if not self.searcher:
            self.searcher = SearchManager(self.file_path)
        
        criteria = FilterCriteria(
            search_type=SearchType.KEYWORD,
            pattern=','.join(keywords),
            case_sensitive=case_sensitive,
            table_names=table_names
        )
        
        print(f"Searching for keywords: {', '.join(keywords)}")
        results = self.searcher.search(criteria)
        self.search_results.extend(results)
        
        print(f"Found {len(results)} keyword matches")
        return results
    
    def search_pattern(self, pattern: str, search_type: SearchType,
                      table_names: Optional[List[str]] = None,
                      case_sensitive: bool = False) -> List[SearchResult]:
        """Search using a specific pattern."""
        if not SearchManager or not FilterCriteria:
            print("Warning: Search functionality not available.")
            return []
        
        if not self.searcher:
            self.searcher = SearchManager(self.file_path)
        
        criteria = FilterCriteria(
            search_type=search_type,
            pattern=pattern,
            case_sensitive=case_sensitive,
            table_names=table_names
        )
        
        print(f"Searching with pattern: {pattern}")
        results = self.searcher.search(criteria)
        self.search_results.extend(results)
        
        print(f"Found {len(results)} pattern matches")
        return results
    
    def filter_results_by_time(self, start_time: datetime.datetime, 
                              end_time: datetime.datetime) -> List[SearchResult]:
        """Filter search results by time range."""
        if not self.searcher:
            return self.search_results
        
        filtered_results = self.searcher.filter_by_time_range(
            self.search_results, start_time, end_time
        )
        
        print(f"Filtered to {len(filtered_results)} results within time range")
        return filtered_results
    
    def filter_results_by_table(self, table_names: List[str]) -> List[SearchResult]:
        """Filter search results by table names."""
        if not self.searcher:
            return self.search_results
        
        filtered_results = self.searcher.filter_by_table(self.search_results, table_names)
        
        print(f"Filtered to {len(filtered_results)} results from specified tables")
        return filtered_results
    
    def generate_forensic_report(self, 
                               investigator_name: str,
                               organization: str,
                               case_number: str,
                               evidence_id: Optional[str] = None,
                               output_dir: str = "forensic_reports") -> Dict[str, Any]:
        """Generate comprehensive forensic report."""
        if not ReportGenerator or not InvestigatorInfo:
            print("Warning: Report generation not available.")
            return {}
        
        # Create investigator info
        investigator = InvestigatorInfo(
            name=investigator_name,
            organization=organization,
            case_number=case_number,
            analysis_date=datetime.datetime.now()
        )
        
        # Create chain of custody if evidence ID provided
        chain_of_custody = None
        if evidence_id:
            chain_of_custody = ChainOfCustody(
                evidence_id=evidence_id,
                description=f"Database file: {self.file_path}",
                location_found="Digital evidence",
                collected_by=investigator_name,
                collection_date=datetime.datetime.now(),
                collection_method="Digital forensics tool",
                storage_location="Secure digital storage"
            )
        
        # Initialize report generator
        if not self.report_generator:
            self.report_generator = ReportGenerator(output_dir)
        
        # Convert temporal and deleted records to dictionaries
        temporal_records_dict = [{
            'table_name': r.table_name,
            'record_id': r.record_id,
            'timestamp': r.timestamp.isoformat(),
            'operation': r.operation,
            'data': r.data,
            'is_deleted': r.is_deleted
        } for r in self.temporal_records]
        
        deleted_records_dict = [{
            'table_name': r.table_name,
            'record_id': r.record_id,
            'timestamp': r.timestamp.isoformat(),
            'operation': r.operation,
            'data': r.data,
            'is_deleted': r.is_deleted
        } for r in self.deleted_records]
        
        # Generate timeline
        timeline = self.generate_timeline()
        
        # Convert metadata to dictionary
        metadata_dict = {
            'db_type': self.metadata.db_type,
            'file_size': self.metadata.file_size,
            'creation_time': self.metadata.creation_time.isoformat() if self.metadata.creation_time else None,
            'modification_time': self.metadata.modification_time.isoformat() if self.metadata.modification_time else None,
            'checksum_md5': self.metadata.checksum_md5,
            'checksum_sha256': self.metadata.checksum_sha256,
            'table_count': self.metadata.table_count,
            'record_count': self.metadata.record_count,
            'schema_info': self.metadata.schema_info
        }
        
        # Generate all reports
        reports = self.report_generator.export_all_reports(
            search_results=self.search_results,
            temporal_records=temporal_records_dict,
            deleted_records=deleted_records_dict,
            metadata=metadata_dict,
            timeline_data=timeline,
            investigator=investigator,
            chain_of_custody=chain_of_custody,
            analysis_duration=0.0  # Could be calculated if needed
        )
        
        print(f"Generated {len(reports)} forensic reports in: {output_dir}")
        return reports
    
    def get_search_summary(self) -> Dict[str, Any]:
        """Get summary of search operations."""
        if not self.searcher:
            return {"error": "Search functionality not available"}
        
        return self.searcher.get_search_summary()

def main():
    """Main function for command-line interface."""
    parser = argparse.ArgumentParser(description='Database Forensic Analysis Tool')
    parser.add_argument('database_file', help='Path to database file to analyze')
    parser.add_argument('-o', '--output', default='forensic_results', 
                       help='Output directory for results (default: forensic_results)')
    parser.add_argument('-v', '--verbose', action='store_true', 
                       help='Enable verbose output')
    
    # Search options
    parser.add_argument('--search-keywords', nargs='+', 
                       help='Search for specific keywords')
    parser.add_argument('--search-suspicious', action='store_true',
                       help='Search for suspicious patterns (emails, URLs, etc.)')
    parser.add_argument('--search-email', action='store_true',
                       help='Search for email addresses')
    parser.add_argument('--search-url', action='store_true',
                       help='Search for URLs')
    parser.add_argument('--search-ip', action='store_true',
                       help='Search for IP addresses')
    parser.add_argument('--search-phone', action='store_true',
                       help='Search for phone numbers')
    parser.add_argument('--search-credit-card', action='store_true',
                       help='Search for credit card numbers')
    parser.add_argument('--search-ssn', action='store_true',
                       help='Search for Social Security Numbers')
    parser.add_argument('--tables', nargs='+',
                       help='Limit search to specific tables')
    parser.add_argument('--case-sensitive', action='store_true',
                       help='Make searches case sensitive')
    
    # Reporting options
    parser.add_argument('--generate-report', action='store_true',
                       help='Generate comprehensive forensic report')
    parser.add_argument('--investigator-name', default='Digital Forensics Analyst',
                       help='Name of the investigator')
    parser.add_argument('--organization', default='Forensic Analysis Unit',
                       help='Organization name')
    parser.add_argument('--case-number', default='CASE-001',
                       help='Case number')
    parser.add_argument('--evidence-id', 
                       help='Evidence ID for chain of custody')
    parser.add_argument('--report-dir', default='forensic_reports',
                       help='Directory for forensic reports')
    
    args = parser.parse_args()
    
    if not os.path.exists(args.database_file):
        print(f"Error: Database file '{args.database_file}' not found.")
        sys.exit(1)
    
    try:
        # Initialize analyzer
        analyzer = DatabaseForensicAnalyzer(args.database_file)
        
        # Perform analysis
        metadata = analyzer.analyze()
        
        # Print results
        print("\n" + "="*50)
        print("DATABASE FORENSIC ANALYSIS RESULTS")
        print("="*50)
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
        
        # Perform searches if requested
        if args.search_keywords:
            print(f"\nSearching for keywords: {', '.join(args.search_keywords)}")
            keyword_results = analyzer.search_keywords(
                args.search_keywords, 
                args.tables, 
                args.case_sensitive
            )
            print(f"Keyword search results: {len(keyword_results)}")
        
        if args.search_suspicious:
            print("\nSearching for suspicious patterns...")
            suspicious_results = analyzer.search_suspicious_patterns(args.tables)
            print(f"Suspicious patterns found: {len(suspicious_results)}")
        
        # Individual pattern searches
        if args.search_email:
            email_results = analyzer.search_pattern("", SearchType.EMAIL, args.tables, args.case_sensitive)
            print(f"Email addresses found: {len(email_results)}")
        
        if args.search_url:
            url_results = analyzer.search_pattern("", SearchType.URL, args.tables, args.case_sensitive)
            print(f"URLs found: {len(url_results)}")
        
        if args.search_ip:
            ip_results = analyzer.search_pattern("", SearchType.IP_ADDRESS, args.tables, args.case_sensitive)
            print(f"IP addresses found: {len(ip_results)}")
        
        if args.search_phone:
            phone_results = analyzer.search_pattern("", SearchType.PHONE, args.tables, args.case_sensitive)
            print(f"Phone numbers found: {len(phone_results)}")
        
        if args.search_credit_card:
            cc_results = analyzer.search_pattern("", SearchType.CREDIT_CARD, args.tables, args.case_sensitive)
            print(f"Credit card numbers found: {len(cc_results)}")
        
        if args.search_ssn:
            ssn_results = analyzer.search_pattern("", SearchType.SSN, args.tables, args.case_sensitive)
            print(f"Social Security Numbers found: {len(ssn_results)}")
        
        # Show search summary
        if analyzer.searcher:
            search_summary = analyzer.get_search_summary()
            print(f"\nSearch Summary:")
            print(f"Total searches performed: {search_summary.get('total_searches', 0)}")
            print(f"Current results count: {search_summary.get('current_results_count', 0)}")
        
        # Export results
        output_path = analyzer.export_results(args.output)
        
        # Generate forensic report if requested
        if args.generate_report:
            print(f"\nGenerating forensic report...")
            reports = analyzer.generate_forensic_report(
                investigator_name=args.investigator_name,
                organization=args.organization,
                case_number=args.case_number,
                evidence_id=args.evidence_id,
                output_dir=args.report_dir
            )
            
            if reports:
                print(f"Generated {len(reports)} forensic reports:")
                for report_type, report_path in reports.items():
                    print(f"  - {report_type}: {report_path}")
        
        print(f"\nAnalysis complete! Results saved to: {output_path}")
        
    except Exception as e:
        print(f"Error during analysis: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)

if __name__ == "__main__":
    main()
