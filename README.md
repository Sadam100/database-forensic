# Database Forensic Analysis Tool

A comprehensive Python tool for analyzing database files to extract temporal and human-readable data for forensic purposes. This tool can identify database types, extract metadata, recover deleted records, and generate forensic timelines.

## Features

### 1. Database File Analysis
- **Automatic DB type detection**: Identifies SQLite, MySQL, PostgreSQL, and other database formats
- **Metadata extraction**: Collects schema details, table names, creation/modification timestamps
- **Checksum/Hash validation**: Calculates MD5/SHA256 hashes to detect tampering

### 2. Data Extraction
- **Readable data recovery**: Extracts tables and presents human-readable content
- **Deleted record recovery**: Recovers records from SQLite freelist pages and unallocated space
- **Temporal data extraction**: Detects timestamps, last access/modification times
- **Partial record reconstruction**: Rebuilds incomplete data from unallocated pages

### 3. Forensic Timeline Generation
- **Activity timeline**: Combines timestamps to generate chronological activity log
- **User interaction visualization**: Shows database operations with timestamps
- **Export capabilities**: Saves results in JSON format for further analysis

## Installation

1. Clone or download the repository
2. Install Python 3.7 or higher
3. Install dependencies (optional for enhanced features):
   ```bash
   pip install -r requirements.txt
   ```

## Usage

### Basic Usage

```bash
python db_forensic_analyzer.py database_file.db
```

### Advanced Usage

```bash
# Specify output directory
python db_forensic_analyzer.py database_file.db -o /path/to/output

# Enable verbose output
python db_forensic_analyzer.py database_file.db -v

# Analyze with custom output directory and verbose logging
python db_forensic_analyzer.py database_file.db -o forensic_results -v
```

### Command Line Options

- `database_file`: Path to the database file to analyze (required)
- `-o, --output`: Output directory for results (default: forensic_results)
- `-v, --verbose`: Enable verbose output for debugging

## Output Files

The tool generates several output files in the specified directory:

1. **metadata.json**: Database metadata including type, size, checksums, and schema information
2. **timeline.json**: Chronological timeline of database activities
3. **temporal_records.json**: Records containing temporal data
4. **deleted_records.json**: Recovered deleted records

## Example Output

### Metadata Example
```json
{
  "db_type": "SQLite",
  "file_size": 2048000,
  "creation_time": "2024-01-15T10:30:00",
  "modification_time": "2024-01-15T15:45:00",
  "checksum_md5": "a1b2c3d4e5f6...",
  "checksum_sha256": "1a2b3c4d5e6f...",
  "table_count": 5,
  "record_count": 1250,
  "schema_info": {
    "tables": [
      {
        "name": "users",
        "columns": [...],
        "row_count": 500
      }
    ]
  }
}
```

### Timeline Example
```json
[
  {
    "timestamp": "2024-01-15 14:30",
    "activity_count": 3,
    "activities": [
      {
        "table": "users",
        "operation": "INSERT",
        "record_id": "123",
        "is_deleted": false,
        "data_preview": "{'id': 123, 'name': 'John Doe', 'email': 'john@example.com'}"
      }
    ]
  }
]
```

## Supported Database Types

- **SQLite**: Full support with deleted record recovery
- **MySQL**: Basic metadata extraction (requires additional dependencies)
- **PostgreSQL**: Basic metadata extraction (requires additional dependencies)
- **Other formats**: Basic file analysis and checksum calculation

## Forensic Capabilities

### SQLite Analysis
- Parses raw SQLite file format
- Recovers deleted records from freelist pages
- Extracts temporal data from timestamp columns
- Analyzes page headers and cell structures

### Deleted Record Recovery
- Scans freelist pages for deleted data
- Parses unallocated space
- Reconstructs partial records
- Identifies data patterns

### Timeline Generation
- Combines all temporal data sources
- Creates chronological activity log
- Groups activities by time periods
- Exports in structured JSON format

## Technical Details

### File Structure
```
db_forensic/
├── db_forensic_analyzer.py    # Main analysis script
├── sqlite_recovery.py         # SQLite-specific recovery module
├── requirements.txt           # Python dependencies
└── README.md                 # This file
```

### Key Classes
- `DatabaseForensicAnalyzer`: Main analysis orchestrator
- `DatabaseTypeDetector`: Identifies database file types
- `ChecksumValidator`: Calculates file hashes
- `SQLiteAnalyzer`: SQLite-specific analysis
- `SQLiteRecovery`: Deleted record recovery for SQLite

## Limitations

1. **SQLite Focus**: Currently optimized for SQLite databases
2. **Recovery Accuracy**: Deleted record recovery may produce false positives
3. **Encrypted Databases**: Cannot analyze password-protected databases
4. **Large Files**: Performance may degrade with very large database files

## Contributing

This tool is designed for forensic analysis and should be used responsibly. When analyzing databases:

1. Always work with copies of original files
2. Maintain chain of custody documentation
3. Verify results with multiple tools
4. Follow legal and ethical guidelines

## Legal Notice

This tool is for educational and legitimate forensic purposes only. Users are responsible for ensuring they have proper authorization to analyze any database files. The authors are not responsible for any misuse of this tool.

## License

This project is provided as-is for educational and research purposes. Please ensure compliance with local laws and regulations when using this tool for forensic analysis.
