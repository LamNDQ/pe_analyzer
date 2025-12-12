"""
Exporter Utilities - Export PE analysis to various formats
"""

import json
from typing import Dict, Any
from datetime import datetime
from ..core.pe_structures import PEInfo


class JSONExporter:
    """Export PE info to JSON"""
    
    @staticmethod
    def export_to_json(pe_info: PEInfo, output_path: str) -> bool:
        """
        Export PE analysis to JSON file
        
        Args:
            pe_info: PEInfo object
            output_path: Output file path
            
        Returns:
            True if successful
        """
        try:
            data = JSONExporter._build_json_data(pe_info)
            
            with open(output_path, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
            
            return True
        except Exception as e:
            print(f"Export error: {e}")
            return False
    
    @staticmethod
    def _build_json_data(pe_info: PEInfo) -> Dict[str, Any]:
        """Build JSON structure from PEInfo"""
        
        data = {
            "metadata": {
                "export_time": datetime.now().isoformat(),
                "analyzer": "PE Analyzer v1.0"
            },
            "file_info": {
                "path": pe_info.file_path,
                "size": pe_info.file_size,
                "type": pe_info.file_type,
                "architecture": pe_info.architecture
            }
        }
        
        # DOS Header
        if pe_info.dos_header:
            dos = pe_info.dos_header
            data["dos_header"] = {
                "e_magic": f"0x{dos.e_magic:04X}",
                "e_magic_string": dos.magic_string,
                "e_lfanew": f"0x{dos.e_lfanew:08X}",
                "is_valid": dos.is_valid
            }
        
        # COFF Header
        if pe_info.coff_header:
            coff = pe_info.coff_header
            data["coff_header"] = {
                "machine": coff.machine_name,
                "machine_value": f"0x{coff.machine:04X}",
                "number_of_sections": coff.number_of_sections,
                "timestamp": coff.timestamp.isoformat(),
                "characteristics": coff.characteristics_list,
                "is_exe": coff.is_exe,
                "is_dll": coff.is_dll
            }
        
        # Optional Header
        if pe_info.optional_header:
            opt = pe_info.optional_header
            data["optional_header"] = {
                "magic": opt.magic_string,
                "entry_point": f"0x{opt.address_of_entry_point:08X}",
                "image_base": f"0x{opt.image_base:016X}",
                "section_alignment": f"0x{opt.section_alignment:08X}",
                "file_alignment": f"0x{opt.file_alignment:08X}",
                "size_of_image": opt.size_of_image,
                "size_of_headers": opt.size_of_headers,
                "subsystem": opt.subsystem_name,
                "dll_characteristics": opt.dll_characteristics_list
            }
        
        # Sections
        data["sections"] = []
        for section in pe_info.sections:
            data["sections"].append({
                "name": section.name,
                "virtual_address": f"0x{section.virtual_address:08X}",
                "virtual_size": section.virtual_size,
                "raw_data_size": section.size_of_raw_data,
                "raw_data_pointer": f"0x{section.pointer_to_raw_data:08X}",
                "characteristics": section.characteristics_list,
                "permissions": section.permissions,
                "entropy": round(section.entropy, 2),
                "is_executable": section.is_executable,
                "is_writable": section.is_writable,
                "is_readable": section.is_readable
            })
        
        # Imports
        data["imports"] = []
        for imp in pe_info.imports:
            data["imports"].append({
                "dll": imp.dll_name,
                "function_count": imp.function_count,
                "functions": imp.functions[:50]  # Limit to first 50
            })
        
        # Exports
        data["exports"] = []
        for exp in pe_info.exports:
            data["exports"].append({
                "name": exp.name,
                "ordinal": exp.ordinal,
                "address": f"0x{exp.address:08X}"
            })
        
        return data


class TextExporter:
    """Export PE info to plain text"""
    
    @staticmethod
    def export_to_text(pe_info: PEInfo, output_path: str) -> bool:
        """
        Export PE analysis to text file
        
        Args:
            pe_info: PEInfo object
            output_path: Output file path
            
        Returns:
            True if successful
        """
        try:
            lines = TextExporter._build_text_report(pe_info)
            
            with open(output_path, 'w', encoding='utf-8') as f:
                f.write('\n'.join(lines))
            
            return True
        except Exception as e:
            print(f"Export error: {e}")
            return False
    
    @staticmethod
    def _build_text_report(pe_info: PEInfo) -> list:
        """Build text report from PEInfo"""
        
        lines = []
        lines.append("=" * 70)
        lines.append("PE ANALYZER REPORT")
        lines.append("=" * 70)
        lines.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append("")
        
        # File Info
        lines.append("FILE INFORMATION")
        lines.append("-" * 70)
        lines.append(f"Path:         {pe_info.file_path}")
        lines.append(f"Size:         {pe_info.file_size:,} bytes")
        lines.append(f"Type:         {pe_info.file_type}")
        lines.append(f"Architecture: {pe_info.architecture}")
        lines.append("")
        
        # DOS Header
        if pe_info.dos_header:
            dos = pe_info.dos_header
            lines.append("DOS HEADER")
            lines.append("-" * 70)
            lines.append(f"Magic:        {dos.magic_string} (0x{dos.e_magic:04X})")
            lines.append(f"PE Offset:    0x{dos.e_lfanew:08X}")
            lines.append(f"Valid:        {dos.is_valid}")
            lines.append("")
        
        # COFF Header
        if pe_info.coff_header:
            coff = pe_info.coff_header
            lines.append("COFF HEADER")
            lines.append("-" * 70)
            lines.append(f"Machine:      {coff.machine_name}")
            lines.append(f"Sections:     {coff.number_of_sections}")
            lines.append(f"Timestamp:    {coff.timestamp}")
            lines.append(f"Characteristics:")
            for char in coff.characteristics_list:
                lines.append(f"  - {char}")
            lines.append("")
        
        # Optional Header
        if pe_info.optional_header:
            opt = pe_info.optional_header
            lines.append("OPTIONAL HEADER")
            lines.append("-" * 70)
            lines.append(f"Magic:        {opt.magic_string}")
            lines.append(f"Entry Point:  0x{opt.address_of_entry_point:08X}")
            lines.append(f"Image Base:   0x{opt.image_base:016X}")
            lines.append(f"Subsystem:    {opt.subsystem_name}")
            lines.append(f"DLL Characteristics:")
            for char in opt.dll_characteristics_list:
                lines.append(f"  - {char}")
            lines.append("")
        
        # Sections
        lines.append("SECTIONS")
        lines.append("-" * 70)
        for section in pe_info.sections:
            lines.append(f"Section: {section.name}")
            lines.append(f"  Virtual Address:  0x{section.virtual_address:08X}")
            lines.append(f"  Virtual Size:     {section.virtual_size:,} bytes")
            lines.append(f"  Raw Data Size:    {section.size_of_raw_data:,} bytes")
            lines.append(f"  Permissions:      {section.permissions}")
            lines.append(f"  Entropy:          {section.entropy:.2f}")
            lines.append("")
        
        # Imports
        if pe_info.imports:
            lines.append(f"IMPORTS ({len(pe_info.imports)} DLLs)")
            lines.append("-" * 70)
            for imp in pe_info.imports[:10]:  # First 10
                lines.append(f"{imp.dll_name}: {imp.function_count} functions")
            if len(pe_info.imports) > 10:
                lines.append(f"... and {len(pe_info.imports) - 10} more DLLs")
            lines.append("")
        
        # Exports
        if pe_info.exports:
            lines.append(f"EXPORTS ({len(pe_info.exports)} functions)")
            lines.append("-" * 70)
            for exp in pe_info.exports[:20]:  # First 20
                lines.append(f"  - {exp.name} (Ordinal: {exp.ordinal})")
            if len(pe_info.exports) > 20:
                lines.append(f"... and {len(pe_info.exports) - 20} more exports")
            lines.append("")
        
        lines.append("=" * 70)
        lines.append("END OF REPORT")
        lines.append("=" * 70)
        
        return lines