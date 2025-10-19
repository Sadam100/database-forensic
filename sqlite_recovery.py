#!/usr/bin/env python3
"""
SQLite Deleted Record Recovery Module
Recovers deleted records from SQLite database files by parsing raw pages.
"""

import struct
import sqlite3
import datetime
from typing import List, Dict, Any, Optional, Tuple
from dataclasses import dataclass

@dataclass
class SQLitePageHeader:
    """SQLite page header structure."""
    page_type: int
    first_freeblock: int
    cell_count: int
    cell_offset: int
    fragmented_bytes: int
    right_most_pointer: int

@dataclass
class CellHeader:
    """SQLite cell header structure."""
    payload_size: int
    row_id: int

class SQLiteRecovery:
    """Recovers deleted records from SQLite databases."""
    
    def __init__(self, file_path: str):
        self.file_path = file_path
        self.page_size = 4096
        self.db_header = None
        
    def read_db_header(self) -> Dict[str, Any]:
        """Read SQLite database header."""
        with open(self.file_path, 'rb') as f:
            header_data = f.read(100)
            
        header = {
            'page_size': struct.unpack('>H', header_data[16:18])[0],
            'file_format_write_version': header_data[18],
            'file_format_read_version': header_data[19],
            'reserved_space': header_data[20],
            'max_embedded_payload_fraction': header_data[21],
            'min_embedded_payload_fraction': header_data[22],
            'leaf_payload_fraction': header_data[23],
            'file_change_counter': struct.unpack('>I', header_data[24:28])[0],
            'database_page_count': struct.unpack('>I', header_data[28:32])[0],
            'first_freelist_trunk_page': struct.unpack('>I', header_data[32:36])[0],
            'freelist_page_count': struct.unpack('>I', header_data[36:40])[0],
            'schema_cookie': struct.unpack('>I', header_data[40:44])[0],
            'schema_format_number': struct.unpack('>I', header_data[44:48])[0],
            'default_page_cache_size': struct.unpack('>I', header_data[48:52])[0],
            'largest_root_b_tree_page': struct.unpack('>I', header_data[52:56])[0],
            'text_encoding': struct.unpack('>I', header_data[56:60])[0],
            'user_version': struct.unpack('>I', header_data[60:64])[0],
            'incremental_vacuum_mode': struct.unpack('>I', header_data[64:68])[0],
            'application_id': struct.unpack('>I', header_data[68:72])[0]
        }
        
        self.page_size = header['page_size']
        self.db_header = header
        return header
    
    def read_page_header(self, page_data: bytes) -> SQLitePageHeader:
        """Read SQLite page header from page data."""
        if len(page_data) < 8:
            return None
            
        page_type = page_data[0]
        first_freeblock = struct.unpack('>H', page_data[1:3])[0]
        cell_count = struct.unpack('>H', page_data[3:5])[0]
        cell_offset = struct.unpack('>H', page_data[5:7])[0]
        fragmented_bytes = page_data[7]
        
        right_most_pointer = 0
        if page_type == 2 or page_type == 5:  # Interior table or index page
            right_most_pointer = struct.unpack('>I', page_data[8:12])[0]
        
        return SQLitePageHeader(
            page_type=page_type,
            first_freeblock=first_freeblock,
            cell_count=cell_count,
            cell_offset=cell_offset,
            fragmented_bytes=fragmented_bytes,
            right_most_pointer=right_most_pointer
        )
    
    def read_cell_header(self, cell_data: bytes) -> CellHeader:
        """Read SQLite cell header from cell data."""
        if len(cell_data) < 4:
            return None
            
        # Read variable-length integer for payload size
        payload_size = 0
        offset = 0
        
        while offset < len(cell_data):
            byte = cell_data[offset]
            offset += 1
            
            if byte < 0x80:
                payload_size = (payload_size << 7) | byte
                break
            else:
                payload_size = (payload_size << 7) | (byte & 0x7F)
        
        # Read row ID
        row_id = 0
        if offset < len(cell_data):
            row_id = struct.unpack('>Q', cell_data[offset:offset+8])[0]
        
        return CellHeader(payload_size=payload_size, row_id=row_id)
    
    def parse_record_data(self, record_data: bytes, column_types: List[str]) -> Dict[str, Any]:
        """Parse record data based on column types."""
        record = {}
        offset = 0
        
        for i, col_type in enumerate(column_types):
            if offset >= len(record_data):
                break
                
            if col_type == 'INTEGER':
                if offset + 8 <= len(record_data):
                    value = struct.unpack('>Q', record_data[offset:offset+8])[0]
                    record[f'col_{i}'] = value
                    offset += 8
            elif col_type == 'TEXT':
                # Read variable-length string
                length = 0
                start_offset = offset
                
                while offset < len(record_data):
                    byte = record_data[offset]
                    offset += 1
                    
                    if byte < 0x80:
                        length = (length << 7) | byte
                        break
                    else:
                        length = (length << 7) | (byte & 0x7F)
                
                if offset + length <= len(record_data):
                    text = record_data[offset:offset+length].decode('utf-8', errors='ignore')
                    record[f'col_{i}'] = text
                    offset += length
            elif col_type == 'REAL':
                if offset + 8 <= len(record_data):
                    value = struct.unpack('>d', record_data[offset:offset+8])[0]
                    record[f'col_{i}'] = value
                    offset += 8
            elif col_type == 'BLOB':
                # Read variable-length blob
                length = 0
                start_offset = offset
                
                while offset < len(record_data):
                    byte = record_data[offset]
                    offset += 1
                    
                    if byte < 0x80:
                        length = (length << 7) | byte
                        break
                    else:
                        length = (length << 7) | (byte & 0x7F)
                
                if offset + length <= len(record_data):
                    blob = record_data[offset:offset+length]
                    record[f'col_{i}'] = blob.hex()
                    offset += length
        
        return record
    
    def scan_freelist_pages(self) -> List[bytes]:
        """Scan freelist pages for deleted records."""
        deleted_data = []
        
        if not self.db_header:
            self.read_db_header()
        
        first_freelist_page = self.db_header['first_freelist_trunk_page']
        if first_freelist_page == 0:
            return deleted_data
        
        with open(self.file_path, 'rb') as f:
            # Read freelist trunk page
            f.seek((first_freelist_page - 1) * self.page_size)
            trunk_data = f.read(self.page_size)
            
            if len(trunk_data) < 4:
                return deleted_data
            
            # Read number of freelist pages
            freelist_count = struct.unpack('>I', trunk_data[0:4])[0]
            
            # Read freelist page numbers
            for i in range(min(freelist_count, (self.page_size - 4) // 4)):
                page_num = struct.unpack('>I', trunk_data[4 + i*4:8 + i*4])[0]
                if page_num > 0:
                    # Read the freelist page
                    f.seek((page_num - 1) * self.page_size)
                    page_data = f.read(self.page_size)
                    deleted_data.append(page_data)
        
        return deleted_data
    
    def recover_deleted_records(self, schema_info: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Recover deleted records from freelist pages."""
        deleted_records = []
        
        if not self.db_header:
            self.read_db_header()
        
        # Get table schemas
        table_schemas = {}
        for table in schema_info.get('tables', []):
            table_name = table['name']
            columns = table['columns']
            column_types = [col[2] for col in columns]  # Column type is at index 2
            table_schemas[table_name] = column_types
        
        # Scan freelist pages
        freelist_data = self.scan_freelist_pages()
        
        for page_data in freelist_data:
            # Look for cell-like structures in freelist pages
            # This is a simplified approach - real recovery would need more sophisticated parsing
            for i in range(0, len(page_data) - 100, 4):  # Check every 4 bytes
                try:
                    # Try to read as cell header
                    cell_header = self.read_cell_header(page_data[i:i+20])
                    if cell_header and cell_header.payload_size > 0 and cell_header.payload_size < 10000:
                        # Try to parse as record data
                        record_data = page_data[i+20:i+20+cell_header.payload_size]
                        if len(record_data) >= cell_header.payload_size:
                            # Try to parse with different table schemas
                            for table_name, column_types in table_schemas.items():
                                try:
                                    parsed_record = self.parse_record_data(record_data, column_types)
                                    if parsed_record:
                                        deleted_records.append({
                                            'table_name': table_name,
                                            'row_id': cell_header.row_id,
                                            'data': parsed_record,
                                            'recovery_method': 'freelist_scan'
                                        })
                                        break
                                except:
                                    continue
                except:
                    continue
        
        return deleted_records
    
    def scan_unallocated_space(self) -> List[bytes]:
        """Scan unallocated space in the database file."""
        unallocated_data = []
        
        if not self.db_header:
            self.read_db_header()
        
        with open(self.file_path, 'rb') as f:
            file_size = f.seek(0, 2)
            f.seek(0)
            
            # Calculate expected database size
            expected_size = self.db_header['database_page_count'] * self.page_size
            
            # Read any data beyond the expected database size
            if file_size > expected_size:
                f.seek(expected_size)
                extra_data = f.read(file_size - expected_size)
                unallocated_data.append(extra_data)
        
        return unallocated_data
