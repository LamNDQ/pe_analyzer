"""
Converter Utilities - RVA <-> Offset conversions
"""

from typing import Optional, List
from ..core.pe_structures import SectionHeader


class AddressConverter:
    """Convert between RVA and File Offset"""
    
    @staticmethod
    def rva_to_offset(rva: int, sections: List[SectionHeader]) -> Optional[int]:
        """
        Chuyển RVA thành File Offset bằng Section Table
        
        Args:
            rva: Relative Virtual Address
            sections: List of SectionHeader
            
        Returns:
            File offset hoặc None nếu không tìm thấy
        """
        for section in sections:
            section_start = section.virtual_address
            section_end = section_start + section.virtual_size
            
            if section_start <= rva < section_end:
                offset_in_section = rva - section_start
                return section.pointer_to_raw_data + offset_in_section
        
        return None
    
    @staticmethod
    def offset_to_rva(offset: int, sections: List[SectionHeader]) -> Optional[int]:
        """
        Chuyển File Offset thành RVA
        
        Args:
            offset: File offset
            sections: List of SectionHeader
            
        Returns:
            RVA hoặc None nếu không tìm thấy
        """
        for section in sections:
            section_start = section.pointer_to_raw_data
            section_end = section_start + section.size_of_raw_data
            
            if section_start <= offset < section_end:
                offset_in_section = offset - section_start
                return section.virtual_address + offset_in_section
        
        return None
    
    @staticmethod
    def rva_to_section(rva: int, sections: List[SectionHeader]) -> Optional[SectionHeader]:
        """
        Tìm section chứa RVA
        
        Args:
            rva: Relative Virtual Address
            sections: List of SectionHeader
            
        Returns:
            SectionHeader hoặc None
        """
        for section in sections:
            section_start = section.virtual_address
            section_end = section_start + section.virtual_size
            
            if section_start <= rva < section_end:
                return section
        
        return None


class ValueConverter:
    """Convert values to different formats"""
    
    @staticmethod
    def to_hex(value: int, width: int = 8) -> str:
        """Convert to hex string with 0x prefix"""
        return f"0x{value:0{width}X}"
    
    @staticmethod
    def to_size_string(size: int) -> str:
        """Convert size to human readable string"""
        if size < 1024:
            return f"{size} bytes"
        elif size < 1024 * 1024:
            return f"{size / 1024:.2f} KB"
        elif size < 1024 * 1024 * 1024:
            return f"{size / (1024 * 1024):.2f} MB"
        else:
            return f"{size / (1024 * 1024 * 1024):.2f} GB"
    
    @staticmethod
    def bytes_to_hex(data: bytes, separator: str = " ") -> str:
        """Convert bytes to hex string"""
        return separator.join(f"{b:02X}" for b in data)