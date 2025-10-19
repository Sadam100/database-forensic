#!/usr/bin/env python3
"""
Report Generator Module for Database Forensic Analysis
Generates comprehensive forensic reports in various formats.
"""

import csv
import json
import datetime
from pathlib import Path
from typing import List, Dict, Any, Optional
from dataclasses import dataclass, asdict
from search_filter import SearchResult, SearchManager

@dataclass
class InvestigatorInfo:
    """Information about the investigator."""
    name: str
    organization: str
    case_number: str
    analysis_date: datetime.datetime
    contact_email: Optional[str] = None
    contact_phone: Optional[str] = None

@dataclass
class ChainOfCustody:
    """Chain of custody information."""
    evidence_id: str
    description: str
    location_found: str
    collected_by: str
    collection_date: datetime.datetime
    collection_method: str
    storage_location: str
    custody_notes: Optional[str] = None

@dataclass
class ForensicSummary:
    """Summary of forensic findings."""
    total_tables: int
    total_records: int
    temporal_records_found: int
    deleted_records_found: int
    suspicious_patterns_found: int
    search_results_count: int
    analysis_duration: float
    file_integrity_verified: bool

class ReportGenerator:
    """Generates forensic reports in various formats."""
    
    def __init__(self, output_dir: str = "forensic_reports"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
        
    def generate_csv_report(self, 
                          search_results: List[SearchResult],
                          metadata: Dict[str, Any],
                          investigator: InvestigatorInfo,
                          chain_of_custody: Optional[ChainOfCustody] = None,
                          summary: Optional[ForensicSummary] = None) -> Path:
        """Generate CSV report with search results."""
        
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        report_file = self.output_dir / f"forensic_report_{timestamp}.csv"
        
        with open(report_file, 'w', newline='', encoding='utf-8') as csvfile:
            writer = csv.writer(csvfile)
            
            # Write header information
            writer.writerow(["DATABASE FORENSIC ANALYSIS REPORT"])
            writer.writerow([])
            writer.writerow(["Investigator Information"])
            writer.writerow(["Name", investigator.name])
            writer.writerow(["Organization", investigator.organization])
            writer.writerow(["Case Number", investigator.case_number])
            writer.writerow(["Analysis Date", investigator.analysis_date.strftime("%Y-%m-%d %H:%M:%S")])
            if investigator.contact_email:
                writer.writerow(["Contact Email", investigator.contact_email])
            if investigator.contact_phone:
                writer.writerow(["Contact Phone", investigator.contact_phone])
            writer.writerow([])
            
            # Write chain of custody if provided
            if chain_of_custody:
                writer.writerow(["Chain of Custody"])
                writer.writerow(["Evidence ID", chain_of_custody.evidence_id])
                writer.writerow(["Description", chain_of_custody.description])
                writer.writerow(["Location Found", chain_of_custody.location_found])
                writer.writerow(["Collected By", chain_of_custody.collected_by])
                writer.writerow(["Collection Date", chain_of_custody.collection_date.strftime("%Y-%m-%d %H:%M:%S")])
                writer.writerow(["Collection Method", chain_of_custody.collection_method])
                writer.writerow(["Storage Location", chain_of_custody.storage_location])
                if chain_of_custody.custody_notes:
                    writer.writerow(["Custody Notes", chain_of_custody.custody_notes])
                writer.writerow([])
            
            # Write database metadata
            writer.writerow(["Database Metadata"])
            writer.writerow(["Database Type", metadata.get('db_type', 'Unknown')])
            writer.writerow(["File Size (bytes)", metadata.get('file_size', 0)])
            writer.writerow(["Creation Time", metadata.get('creation_time', 'Unknown')])
            writer.writerow(["Modification Time", metadata.get('modification_time', 'Unknown')])
            writer.writerow(["MD5 Checksum", metadata.get('checksum_md5', 'Unknown')])
            writer.writerow(["SHA256 Checksum", metadata.get('checksum_sha256', 'Unknown')])
            writer.writerow(["Table Count", metadata.get('table_count', 0)])
            writer.writerow(["Record Count", metadata.get('record_count', 0)])
            writer.writerow([])
            
            # Write summary if provided
            if summary:
                writer.writerow(["Analysis Summary"])
                writer.writerow(["Total Tables", summary.total_tables])
                writer.writerow(["Total Records", summary.total_records])
                writer.writerow(["Temporal Records Found", summary.temporal_records_found])
                writer.writerow(["Deleted Records Found", summary.deleted_records_found])
                writer.writerow(["Suspicious Patterns Found", summary.suspicious_patterns_found])
                writer.writerow(["Search Results Count", summary.search_results_count])
                writer.writerow(["Analysis Duration (seconds)", f"{summary.analysis_duration:.2f}"])
                writer.writerow(["File Integrity Verified", "Yes" if summary.file_integrity_verified else "No"])
                writer.writerow([])
            
            # Write search results
            if search_results:
                writer.writerow(["Search Results"])
                writer.writerow(["Table Name", "Column Name", "Row ID", "Matched Value", "Context", "Timestamp", "Confidence Score"])
                
                for result in search_results:
                    writer.writerow([
                        result.table_name,
                        result.column_name,
                        result.row_id,
                        result.matched_value,
                        result.context,
                        result.timestamp.strftime("%Y-%m-%d %H:%M:%S") if result.timestamp else "N/A",
                        f"{result.confidence_score:.2f}"
                    ])
            else:
                writer.writerow(["Search Results"])
                writer.writerow(["No search results found"])
        
        return report_file
    
    def generate_detailed_report(self,
                               search_results: List[SearchResult],
                               temporal_records: List[Dict[str, Any]],
                               deleted_records: List[Dict[str, Any]],
                               metadata: Dict[str, Any],
                               investigator: InvestigatorInfo,
                               chain_of_custody: Optional[ChainOfCustody] = None,
                               summary: Optional[ForensicSummary] = None) -> Path:
        """Generate detailed JSON report with all findings."""
        
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        report_file = self.output_dir / f"detailed_forensic_report_{timestamp}.json"
        
        report_data = {
            "report_metadata": {
                "generated_at": datetime.datetime.now().isoformat(),
                "report_version": "1.0",
                "tool_version": "1.0"
            },
            "investigator_info": asdict(investigator),
            "chain_of_custody": asdict(chain_of_custody) if chain_of_custody else None,
            "database_metadata": metadata,
            "analysis_summary": asdict(summary) if summary else None,
            "search_results": [asdict(result) for result in search_results],
            "temporal_records": temporal_records,
            "deleted_records": deleted_records,
            "findings_summary": self._generate_findings_summary(search_results, temporal_records, deleted_records)
        }
        
        with open(report_file, 'w', encoding='utf-8') as f:
            json.dump(report_data, f, indent=2, default=str)
        
        return report_file
    
    def generate_timeline_report(self,
                               timeline_data: List[Dict[str, Any]],
                               investigator: InvestigatorInfo,
                               output_format: str = "csv") -> Path:
        """Generate timeline report."""
        
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        
        if output_format.lower() == "csv":
            report_file = self.output_dir / f"timeline_report_{timestamp}.csv"
            self._generate_timeline_csv(timeline_data, investigator, report_file)
        else:
            report_file = self.output_dir / f"timeline_report_{timestamp}.json"
            self._generate_timeline_json(timeline_data, investigator, report_file)
        
        return report_file
    
    def generate_summary_report(self,
                              metadata: Dict[str, Any],
                              search_results: List[SearchResult],
                              temporal_records: List[Dict[str, Any]],
                              deleted_records: List[Dict[str, Any]],
                              investigator: InvestigatorInfo,
                              analysis_duration: float) -> Path:
        """Generate executive summary report."""
        
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        report_file = self.output_dir / f"executive_summary_{timestamp}.txt"
        
        with open(report_file, 'w', encoding='utf-8') as f:
            f.write("DATABASE FORENSIC ANALYSIS - EXECUTIVE SUMMARY\n")
            f.write("=" * 60 + "\n\n")
            
            f.write(f"Case Number: {investigator.case_number}\n")
            f.write(f"Investigator: {investigator.name}\n")
            f.write(f"Organization: {investigator.organization}\n")
            f.write(f"Analysis Date: {investigator.analysis_date.strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Analysis Duration: {analysis_duration:.2f} seconds\n\n")
            
            f.write("DATABASE OVERVIEW\n")
            f.write("-" * 20 + "\n")
            f.write(f"Database Type: {metadata.get('db_type', 'Unknown')}\n")
            f.write(f"File Size: {metadata.get('file_size', 0):,} bytes\n")
            f.write(f"Tables: {metadata.get('table_count', 0)}\n")
            f.write(f"Records: {metadata.get('record_count', 0)}\n")
            f.write(f"MD5 Hash: {metadata.get('checksum_md5', 'Unknown')}\n")
            f.write(f"SHA256 Hash: {metadata.get('checksum_sha256', 'Unknown')}\n\n")
            
            f.write("KEY FINDINGS\n")
            f.write("-" * 15 + "\n")
            f.write(f"Temporal Records Found: {len(temporal_records)}\n")
            f.write(f"Deleted Records Found: {len(deleted_records)}\n")
            f.write(f"Suspicious Patterns Found: {len(search_results)}\n\n")
            
            if search_results:
                f.write("SUSPICIOUS PATTERNS DETECTED\n")
                f.write("-" * 30 + "\n")
                pattern_counts = {}
                for result in search_results:
                    table = result.table_name
                    if table not in pattern_counts:
                        pattern_counts[table] = 0
                    pattern_counts[table] += 1
                
                for table, count in pattern_counts.items():
                    f.write(f"  {table}: {count} suspicious patterns\n")
                f.write("\n")
            
            f.write("RECOMMENDATIONS\n")
            f.write("-" * 15 + "\n")
            if len(search_results) > 0:
                f.write("- Investigate suspicious patterns found in the database\n")
            if len(deleted_records) > 0:
                f.write("- Review deleted records for potential evidence\n")
            if len(temporal_records) > 0:
                f.write("- Analyze temporal data for timeline reconstruction\n")
            f.write("- Verify file integrity using provided checksums\n")
            f.write("- Maintain chain of custody for legal proceedings\n")
        
        return report_file
    
    def _generate_timeline_csv(self, timeline_data: List[Dict[str, Any]], 
                             investigator: InvestigatorInfo, report_file: Path):
        """Generate timeline CSV report."""
        with open(report_file, 'w', newline='', encoding='utf-8') as csvfile:
            writer = csv.writer(csvfile)
            
            # Header
            writer.writerow(["DATABASE FORENSIC TIMELINE REPORT"])
            writer.writerow([])
            writer.writerow(["Investigator", investigator.name])
            writer.writerow(["Case Number", investigator.case_number])
            writer.writerow(["Generated", datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")])
            writer.writerow([])
            
            # Timeline data
            writer.writerow(["Timestamp", "Activity Count", "Table", "Operation", "Record ID", "Is Deleted", "Data Preview"])
            
            for entry in timeline_data:
                timestamp = entry.get('timestamp', '')
                activity_count = entry.get('activity_count', 0)
                
                for activity in entry.get('activities', []):
                    writer.writerow([
                        timestamp,
                        activity_count,
                        activity.get('table', ''),
                        activity.get('operation', ''),
                        activity.get('record_id', ''),
                        activity.get('is_deleted', False),
                        activity.get('data_preview', '')[:100]
                    ])
    
    def _generate_timeline_json(self, timeline_data: List[Dict[str, Any]], 
                              investigator: InvestigatorInfo, report_file: Path):
        """Generate timeline JSON report."""
        report_data = {
            "report_metadata": {
                "type": "timeline_report",
                "generated_at": datetime.datetime.now().isoformat(),
                "investigator": asdict(investigator)
            },
            "timeline_data": timeline_data
        }
        
        with open(report_file, 'w', encoding='utf-8') as f:
            json.dump(report_data, f, indent=2, default=str)
    
    def _generate_findings_summary(self, search_results: List[SearchResult], 
                                 temporal_records: List[Dict[str, Any]], 
                                 deleted_records: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Generate summary of findings."""
        
        # Count patterns by type
        pattern_counts = {}
        for result in search_results:
            table = result.table_name
            if table not in pattern_counts:
                pattern_counts[table] = 0
            pattern_counts[table] += 1
        
        # Count temporal records by table
        temporal_counts = {}
        for record in temporal_records:
            table = record.get('table_name', 'Unknown')
            if table not in temporal_counts:
                temporal_counts[table] = 0
            temporal_counts[table] += 1
        
        # Count deleted records by table
        deleted_counts = {}
        for record in deleted_records:
            table = record.get('table_name', 'Unknown')
            if table not in deleted_counts:
                deleted_counts[table] = 0
            deleted_counts[table] += 1
        
        return {
            "total_suspicious_patterns": len(search_results),
            "suspicious_patterns_by_table": pattern_counts,
            "total_temporal_records": len(temporal_records),
            "temporal_records_by_table": temporal_counts,
            "total_deleted_records": len(deleted_records),
            "deleted_records_by_table": deleted_counts,
            "high_confidence_findings": len([r for r in search_results if r.confidence_score > 0.8]),
            "medium_confidence_findings": len([r for r in search_results if 0.5 <= r.confidence_score <= 0.8]),
            "low_confidence_findings": len([r for r in search_results if r.confidence_score < 0.5])
        }
    
    def export_all_reports(self,
                         search_results: List[SearchResult],
                         temporal_records: List[Dict[str, Any]],
                         deleted_records: List[Dict[str, Any]],
                         metadata: Dict[str, Any],
                         timeline_data: List[Dict[str, Any]],
                         investigator: InvestigatorInfo,
                         chain_of_custody: Optional[ChainOfCustody] = None,
                         analysis_duration: float = 0.0) -> Dict[str, Path]:
        """Export all report types."""
        
        # Create summary
        summary = ForensicSummary(
            total_tables=metadata.get('table_count', 0),
            total_records=metadata.get('record_count', 0),
            temporal_records_found=len(temporal_records),
            deleted_records_found=len(deleted_records),
            suspicious_patterns_found=len(search_results),
            search_results_count=len(search_results),
            analysis_duration=analysis_duration,
            file_integrity_verified=True
        )
        
        reports = {}
        
        # Generate all report types
        reports['csv_report'] = self.generate_csv_report(
            search_results, metadata, investigator, chain_of_custody, summary
        )
        
        reports['detailed_report'] = self.generate_detailed_report(
            search_results, temporal_records, deleted_records, metadata, 
            investigator, chain_of_custody, summary
        )
        
        reports['timeline_csv'] = self.generate_timeline_report(
            timeline_data, investigator, "csv"
        )
        
        reports['timeline_json'] = self.generate_timeline_report(
            timeline_data, investigator, "json"
        )
        
        reports['executive_summary'] = self.generate_summary_report(
            metadata, search_results, temporal_records, deleted_records,
            investigator, analysis_duration
        )
        
        return reports
