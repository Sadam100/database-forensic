#!/usr/bin/env python3
"""
Search and Filtering Module for Database Forensic Analysis
Provides advanced search capabilities and pattern matching for forensic investigations.
"""

import re
import sqlite3
import datetime
from typing import List, Dict, Any, Optional, Tuple, Union
from dataclasses import dataclass
from enum import Enum

class SearchType(Enum):
    """Types of search operations."""
    KEYWORD = "keyword"
    REGEX = "regex"
    EMAIL = "email"
    URL = "url"
    IP_ADDRESS = "ip_address"
    PHONE = "phone"
    CREDIT_CARD = "credit_card"
    SSN = "ssn"

@dataclass
class FilterCriteria:
    """Container for search filter criteria."""
    search_type: SearchType
    pattern: str
    case_sensitive: bool = False
    table_names: Optional[List[str]] = None
    column_names: Optional[List[str]] = None
    time_range_start: Optional[datetime.datetime] = None
    time_range_end: Optional[datetime.datetime] = None
    user_filters: Optional[Dict[str, Any]] = None

@dataclass
class SearchResult:
    """Container for search results."""
    table_name: str
    column_name: str
    row_id: str
    matched_value: str
    context: str
    timestamp: Optional[datetime.datetime] = None
    confidence_score: float = 1.0

class PatternMatcher:
    """Handles pattern matching for various data types."""
    
    # Predefined patterns for common forensic data types
    PATTERNS = {
        SearchType.EMAIL: r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
        SearchType.URL: r'https?://(?:[-\w.])+(?:[:\d]+)?(?:/(?:[\w/_.])*(?:\?(?:[\w&=%.])*)?(?:#(?:[\w.])*)?)?',
        SearchType.IP_ADDRESS: r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b',
        SearchType.PHONE: r'(\+?1[-.\s]?)?\(?([0-9]{3})\)?[-.\s]?([0-9]{3})[-.\s]?([0-9]{4})',
        SearchType.CREDIT_CARD: r'\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|3[0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b',
        SearchType.SSN: r'\b(?:[0-9]{3}-?[0-9]{2}-?[0-9]{4})\b'
    }
    
    @classmethod
    def get_pattern(cls, search_type: SearchType) -> str:
        """Get regex pattern for search type."""
        return cls.PATTERNS.get(search_type, '')
    
    @classmethod
    def validate_pattern(cls, pattern: str) -> bool:
        """Validate if regex pattern is valid."""
        try:
            re.compile(pattern)
            return True
        except re.error:
            return False
    
    @classmethod
    def extract_matches(cls, text: str, pattern: str, case_sensitive: bool = False) -> List[Tuple[str, int, int]]:
        """Extract matches from text with their positions."""
        flags = 0 if case_sensitive else re.IGNORECASE
        matches = []
        
        try:
            for match in re.finditer(pattern, text, flags):
                matches.append((match.group(), match.start(), match.end()))
        except re.error:
            pass
        
        return matches

class DatabaseSearcher:
    """Handles database search operations."""
    
    def __init__(self, file_path: str):
        self.file_path = file_path
        self.connection = None
        
    def __enter__(self):
        self.connection = sqlite3.connect(self.file_path)
        return self
        
    def __exit__(self, exc_type, exc_val, exc_tb):
        if self.connection:
            self.connection.close()
    
    def search_keywords(self, keywords: List[str], criteria: FilterCriteria) -> List[SearchResult]:
        """Search for keywords in database."""
        results = []
        
        try:
            cursor = self.connection.cursor()
            
            # Get tables to search
            tables = self._get_search_tables(criteria.table_names)
            
            for table_name in tables:
                # Get table schema
                cursor.execute(f"PRAGMA table_info({table_name})")
                columns = cursor.fetchall()
                
                # Filter columns if specified
                search_columns = self._get_search_columns(columns, criteria.column_names)
                
                for col_name, col_type in search_columns:
                    # Search in each column
                    cursor.execute(f"SELECT rowid, {col_name} FROM {table_name}")
                    rows = cursor.fetchall()
                    
                    for row_id, value in rows:
                        if value is None:
                            continue
                            
                        value_str = str(value)
                        
                        for keyword in keywords:
                            if self._matches_keyword(value_str, keyword, criteria.case_sensitive):
                                # Get context around the match
                                context = self._get_context(value_str, keyword, criteria.case_sensitive)
                                
                                # Check time filters
                                if not self._passes_time_filter(table_name, row_id, criteria):
                                    continue
                                
                                results.append(SearchResult(
                                    table_name=table_name,
                                    column_name=col_name,
                                    row_id=str(row_id),
                                    matched_value=value_str,
                                    context=context,
                                    timestamp=self._get_record_timestamp(table_name, row_id),
                                    confidence_score=self._calculate_confidence(value_str, keyword)
                                ))
                                
        except Exception as e:
            print(f"Error in keyword search: {e}")
            
        return results
    
    def search_patterns(self, criteria: FilterCriteria) -> List[SearchResult]:
        """Search using regex patterns."""
        results = []
        
        try:
            cursor = self.connection.cursor()
            
            # Get pattern
            if criteria.search_type in PatternMatcher.PATTERNS:
                pattern = PatternMatcher.get_pattern(criteria.search_type)
            else:
                pattern = criteria.pattern
            
            if not PatternMatcher.validate_pattern(pattern):
                print(f"Invalid regex pattern: {pattern}")
                return results
            
            # Get tables to search
            tables = self._get_search_tables(criteria.table_names)
            
            for table_name in tables:
                # Get table schema
                cursor.execute(f"PRAGMA table_info({table_name})")
                columns = cursor.fetchall()
                
                # Filter columns if specified
                search_columns = self._get_search_columns(columns, criteria.column_names)
                
                for col_name, col_type in search_columns:
                    # Search in each column
                    cursor.execute(f"SELECT rowid, {col_name} FROM {table_name}")
                    rows = cursor.fetchall()
                    
                    for row_id, value in rows:
                        if value is None:
                            continue
                            
                        value_str = str(value)
                        matches = PatternMatcher.extract_matches(
                            value_str, pattern, criteria.case_sensitive
                        )
                        
                        for match_text, start, end in matches:
                            # Check time filters
                            if not self._passes_time_filter(table_name, row_id, criteria):
                                continue
                            
                            # Get context around the match
                            context = self._get_context(value_str, match_text, criteria.case_sensitive)
                            
                            results.append(SearchResult(
                                table_name=table_name,
                                column_name=col_name,
                                row_id=str(row_id),
                                matched_value=match_text,
                                context=context,
                                timestamp=self._get_record_timestamp(table_name, row_id),
                                confidence_score=self._calculate_pattern_confidence(match_text, criteria.search_type)
                            ))
                            
        except Exception as e:
            print(f"Error in pattern search: {e}")
            
        return results
    
    def search_suspicious_strings(self, criteria: FilterCriteria) -> List[SearchResult]:
        """Search for suspicious strings and patterns."""
        results = []
        
        # Define suspicious patterns
        suspicious_patterns = [
            (SearchType.EMAIL, "Email addresses"),
            (SearchType.URL, "URLs"),
            (SearchType.IP_ADDRESS, "IP addresses"),
            (SearchType.PHONE, "Phone numbers"),
            (SearchType.CREDIT_CARD, "Credit card numbers"),
            (SearchType.SSN, "Social Security Numbers")
        ]
        
        for pattern_type, description in suspicious_patterns:
            pattern_criteria = FilterCriteria(
                search_type=pattern_type,
                pattern="",
                case_sensitive=criteria.case_sensitive,
                table_names=criteria.table_names,
                column_names=criteria.column_names,
                time_range_start=criteria.time_range_start,
                time_range_end=criteria.time_range_end,
                user_filters=criteria.user_filters
            )
            
            pattern_results = self.search_patterns(pattern_criteria)
            results.extend(pattern_results)
            
        return results
    
    def filter_by_time_range(self, results: List[SearchResult], 
                           start_time: datetime.datetime, 
                           end_time: datetime.datetime) -> List[SearchResult]:
        """Filter results by time range."""
        filtered_results = []
        
        for result in results:
            if result.timestamp:
                if start_time <= result.timestamp <= end_time:
                    filtered_results.append(result)
            else:
                # Include results without timestamps if no time filter specified
                filtered_results.append(result)
                
        return filtered_results
    
    def filter_by_table(self, results: List[SearchResult], table_names: List[str]) -> List[SearchResult]:
        """Filter results by table names."""
        return [r for r in results if r.table_name in table_names]
    
    def filter_by_user(self, results: List[SearchResult], user_filters: Dict[str, Any]) -> List[SearchResult]:
        """Filter results by user criteria."""
        filtered_results = []
        
        for result in results:
            # This would need to be customized based on your user identification logic
            # For now, we'll implement a basic approach
            if self._matches_user_criteria(result, user_filters):
                filtered_results.append(result)
                
        return filtered_results
    
    def _get_search_tables(self, table_names: Optional[List[str]]) -> List[str]:
        """Get list of tables to search."""
        if table_names:
            return table_names
        
        cursor = self.connection.cursor()
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
        return [row[0] for row in cursor.fetchall()]
    
    def _get_search_columns(self, columns: List[Tuple], column_names: Optional[List[str]]) -> List[Tuple[str, str]]:
        """Get list of columns to search."""
        search_columns = []
        
        for col in columns:
            col_name = col[1]
            col_type = col[2]
            
            if column_names is None or col_name in column_names:
                search_columns.append((col_name, col_type))
                
        return search_columns
    
    def _matches_keyword(self, text: str, keyword: str, case_sensitive: bool) -> bool:
        """Check if text matches keyword."""
        if case_sensitive:
            return keyword in text
        else:
            return keyword.lower() in text.lower()
    
    def _get_context(self, text: str, match: str, case_sensitive: bool, context_length: int = 50) -> str:
        """Get context around a match."""
        if case_sensitive:
            index = text.find(match)
        else:
            index = text.lower().find(match.lower())
        
        if index == -1:
            return text[:context_length] + "..." if len(text) > context_length else text
        
        start = max(0, index - context_length // 2)
        end = min(len(text), index + len(match) + context_length // 2)
        
        context = text[start:end]
        if start > 0:
            context = "..." + context
        if end < len(text):
            context = context + "..."
            
        return context
    
    def _passes_time_filter(self, table_name: str, row_id: int, criteria: FilterCriteria) -> bool:
        """Check if record passes time filter."""
        if not criteria.time_range_start and not criteria.time_range_end:
            return True
        
        # Get record timestamp
        timestamp = self._get_record_timestamp(table_name, row_id)
        if not timestamp:
            return True
        
        if criteria.time_range_start and timestamp < criteria.time_range_start:
            return False
        if criteria.time_range_end and timestamp > criteria.time_range_end:
            return False
            
        return True
    
    def _get_record_timestamp(self, table_name: str, row_id: int) -> Optional[datetime.datetime]:
        """Get timestamp for a record."""
        try:
            cursor = self.connection.cursor()
            
            # Look for timestamp columns
            cursor.execute(f"PRAGMA table_info({table_name})")
            columns = cursor.fetchall()
            
            timestamp_columns = []
            for col in columns:
                col_name = col[1].lower()
                if any(keyword in col_name for keyword in ['time', 'date', 'created', 'modified', 'updated', 'timestamp']):
                    timestamp_columns.append(col[1])
            
            if timestamp_columns:
                # Get the first timestamp column value
                cursor.execute(f"SELECT {timestamp_columns[0]} FROM {table_name} WHERE rowid = ?", (row_id,))
                result = cursor.fetchone()
                
                if result and result[0]:
                    timestamp_value = result[0]
                    
                    # Try to parse timestamp
                    if isinstance(timestamp_value, str):
                        for fmt in ['%Y-%m-%d %H:%M:%S', '%Y-%m-%d', '%d/%m/%Y', '%m/%d/%Y']:
                            try:
                                return datetime.datetime.strptime(timestamp_value, fmt)
                            except ValueError:
                                continue
                    else:
                        return datetime.datetime.fromtimestamp(timestamp_value)
                        
        except Exception:
            pass
            
        return None
    
    def _calculate_confidence(self, text: str, keyword: str) -> float:
        """Calculate confidence score for keyword match."""
        # Simple confidence based on exact match
        if keyword.lower() == text.lower():
            return 1.0
        elif keyword.lower() in text.lower():
            return 0.8
        else:
            return 0.5
    
    def _calculate_pattern_confidence(self, match: str, search_type: SearchType) -> float:
        """Calculate confidence score for pattern match."""
        # Higher confidence for more specific patterns
        confidence_scores = {
            SearchType.EMAIL: 0.9,
            SearchType.CREDIT_CARD: 0.95,
            SearchType.SSN: 0.9,
            SearchType.PHONE: 0.8,
            SearchType.IP_ADDRESS: 0.7,
            SearchType.URL: 0.8
        }
        
        return confidence_scores.get(search_type, 0.5)
    
    def _matches_user_criteria(self, result: SearchResult, user_filters: Dict[str, Any]) -> bool:
        """Check if result matches user criteria."""
        # This is a placeholder - implement based on your user identification logic
        return True

class SearchManager:
    """Manages search operations and results."""
    
    def __init__(self, file_path: str):
        self.file_path = file_path
        self.search_history = []
        self.current_results = []
    
    def search(self, criteria: FilterCriteria) -> List[SearchResult]:
        """Perform search based on criteria."""
        with DatabaseSearcher(self.file_path) as searcher:
            if criteria.search_type == SearchType.KEYWORD:
                # Split pattern into keywords
                keywords = [k.strip() for k in criteria.pattern.split(',') if k.strip()]
                results = searcher.search_keywords(keywords, criteria)
            elif criteria.search_type in PatternMatcher.PATTERNS:
                results = searcher.search_patterns(criteria)
            else:
                results = searcher.search_patterns(criteria)
            
            # Apply additional filters
            if criteria.time_range_start or criteria.time_range_end:
                results = self.filter_by_time_range(
                    results, 
                    criteria.time_range_start or datetime.datetime.min,
                    criteria.time_range_end or datetime.datetime.max
                )
            
            if criteria.table_names:
                results = self.filter_by_table(results, criteria.table_names)
            
            if criteria.user_filters:
                results = self.filter_by_user(results, criteria.user_filters)
            
            # Store results
            self.current_results = results
            self.search_history.append({
                'criteria': criteria,
                'results_count': len(results),
                'timestamp': datetime.datetime.now()
            })
            
            return results
    
    def search_suspicious_patterns(self, table_names: Optional[List[str]] = None) -> List[SearchResult]:
        """Search for all suspicious patterns."""
        criteria = FilterCriteria(
            search_type=SearchType.KEYWORD,
            pattern="",
            table_names=table_names
        )
        
        with DatabaseSearcher(self.file_path) as searcher:
            results = searcher.search_suspicious_strings(criteria)
            self.current_results = results
            return results
    
    def filter_by_time_range(self, results: List[SearchResult], 
                           start_time: datetime.datetime, 
                           end_time: datetime.datetime) -> List[SearchResult]:
        """Filter results by time range."""
        filtered_results = []
        
        for result in results:
            if result.timestamp:
                if start_time <= result.timestamp <= end_time:
                    filtered_results.append(result)
            else:
                # Include results without timestamps if no time filter specified
                filtered_results.append(result)
                
        return filtered_results
    
    def filter_by_table(self, results: List[SearchResult], table_names: List[str]) -> List[SearchResult]:
        """Filter results by table names."""
        return [r for r in results if r.table_name in table_names]
    
    def filter_by_user(self, results: List[SearchResult], user_filters: Dict[str, Any]) -> List[SearchResult]:
        """Filter results by user criteria."""
        filtered_results = []
        
        for result in results:
            # This would need to be customized based on your user identification logic
            # For now, we'll implement a basic approach
            if self._matches_user_criteria(result, user_filters):
                filtered_results.append(result)
                
        return filtered_results
    
    def _matches_user_criteria(self, result: SearchResult, user_filters: Dict[str, Any]) -> bool:
        """Check if result matches user criteria."""
        # This is a placeholder - implement based on your user identification logic
        return True
    
    def get_search_summary(self) -> Dict[str, Any]:
        """Get summary of search operations."""
        return {
            'total_searches': len(self.search_history),
            'current_results_count': len(self.current_results),
            'search_history': self.search_history
        }
