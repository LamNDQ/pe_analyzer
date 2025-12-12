"""
Formatter Utilities - Format data for display
"""

from datetime import datetime
from typing import List, Dict, Any


class DataFormatter:
    """Format data for GUI display"""
    
    @staticmethod
    def format_timestamp(timestamp: int) -> str:
        """
        Format Unix timestamp
        
        Args:
            timestamp: Unix timestamp
            
        Returns:
            Formatted string: "YYYY-MM-DD HH:MM:SS"
        """
        try:
            dt = datetime.fromtimestamp(timestamp)
            return dt.strftime("%Y-%m-%d %H:%M:%S")
        except:
            return f"Invalid timestamp: {timestamp}"
    
    @staticmethod
    def format_hex(value: int, width: int = 8, prefix: bool = True) -> str:
        """
        Format integer as hex
        
        Args:
            value: Integer value
            width: Width of hex string (default 8)
            prefix: Include "0x" prefix
            
        Returns:
            Hex string
        """
        hex_str = f"{value:0{width}X}"
        return f"0x{hex_str}" if prefix else hex_str
    
    @staticmethod
    def format_address(address: int, is_64bit: bool = False) -> str:
        """
        Format memory address
        
        Args:
            address: Memory address
            is_64bit: Is 64-bit address
            
        Returns:
            Formatted address string
        """
        width = 16 if is_64bit else 8
        return DataFormatter.format_hex(address, width)
    
    @staticmethod
    def format_size(size: int) -> str:
        """
        Format file size with units
        
        Args:
            size: Size in bytes
            
        Returns:
            Human readable size string
        """
        if size < 1024:
            return f"{size} B"
        elif size < 1024 * 1024:
            return f"{size / 1024:.2f} KB ({size:,} bytes)"
        elif size < 1024 * 1024 * 1024:
            return f"{size / (1024 * 1024):.2f} MB ({size:,} bytes)"
        else:
            return f"{size / (1024 * 1024 * 1024):.2f} GB ({size:,} bytes)"
    
    @staticmethod
    def format_flags(flags: List[str], max_per_line: int = 3) -> str:
        """
        Format flag list with line breaks
        
        Args:
            flags: List of flag names
            max_per_line: Maximum flags per line
            
        Returns:
            Formatted string with line breaks
        """
        if not flags:
            return "None"
        
        lines = []
        for i in range(0, len(flags), max_per_line):
            chunk = flags[i:i+max_per_line]
            lines.append(", ".join(chunk))
        
        return "\n".join(lines)
    
    @staticmethod
    def format_entropy(entropy: float) -> str:
        """
        Format entropy value with warning
        
        Args:
            entropy: Entropy value (0-8)
            
        Returns:
            Formatted string with emoji indicator
        """
        if entropy >= 7.0:
            return f"{entropy:.2f} 🔴 (Very High - Likely Packed/Encrypted)"
        elif entropy >= 6.5:
            return f"{entropy:.2f} 🟠 (High - Possibly Packed)"
        elif entropy >= 5.5:
            return f"{entropy:.2f} 🟡 (Medium-High)"
        else:
            return f"{entropy:.2f} 🟢 (Normal)"
    
    @staticmethod
    def format_permissions(is_read: bool, is_write: bool, is_execute: bool) -> str:
        """
        Format section permissions like Unix (rwx)
        
        Args:
            is_read: Has read permission
            is_write: Has write permission
            is_execute: Has execute permission
            
        Returns:
            Permission string (e.g., "r-x", "rw-")
        """
        r = 'R' if is_read else '-'
        w = 'W' if is_write else '-'
        x = 'X' if is_execute else '-'
        return f"{r}{w}{x}"
    
    @staticmethod
    def format_table_data(data: Dict[str, Any]) -> List[tuple]:
        """
        Convert dictionary to list of (key, value) tuples for table
        
        Args:
            data: Dictionary of data
            
        Returns:
            List of (key, value) tuples
        """
        return [(str(k), str(v)) for k, v in data.items()]
    
    @staticmethod
    def truncate_string(text: str, max_length: int = 100) -> str:
        """
        Truncate long string with ellipsis
        
        Args:
            text: Input string
            max_length: Maximum length
            
        Returns:
            Truncated string
        """
        if len(text) <= max_length:
            return text
        return text[:max_length-3] + "..."


class HexFormatter:
    """Format binary data as hex dump"""
    
    @staticmethod
    def format_hex_dump(data: bytes, offset: int = 0, 
                       bytes_per_line: int = 16) -> str:
        """
        Create hex dump string
        
        Args:
            data: Binary data
            offset: Starting offset
            bytes_per_line: Bytes per line (typically 16)
            
        Returns:
            Formatted hex dump
        """
        lines = []
        
        for i in range(0, len(data), bytes_per_line):
            chunk = data[i:i+bytes_per_line]
            
            # Offset column
            addr = f"{offset + i:08X}"
            
            # Hex columns
            hex_part = ' '.join(f'{b:02X}' for b in chunk)
            hex_part = hex_part.ljust(bytes_per_line * 3 - 1)
            
            # ASCII column
            ascii_part = ''.join(
                chr(b) if 32 <= b < 127 else '.' 
                for b in chunk
            )
            
            lines.append(f"{addr}:  {hex_part}  |{ascii_part}|")
        
        return '\n'.join(lines)
    
    @staticmethod
    def format_hex_bytes(data: bytes, separator: str = " ") -> str:
        """
        Format bytes as hex string with separator
        
        Args:
            data: Binary data
            separator: Separator between bytes
            
        Returns:
            Hex string
        """
        return separator.join(f"{b:02X}" for b in data)