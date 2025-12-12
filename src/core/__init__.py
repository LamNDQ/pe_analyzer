"""
Core PE Parsing Modules
Chứa các module chính để parse và phân tích PE file
"""

from .pe_parser import PEParser, PEParserError
from .pe_structures import (
    DOSHeader,
    COFFHeader,
    OptionalHeader,
    SectionHeader,
    ImportEntry,
    ExportEntry,
    PEInfo
)
from .validator import PEValidator

# Export các class chính
__all__ = [
    # Parser
    'PEParser',
    'PEParserError',
    
    # Structures
    'DOSHeader',
    'COFFHeader',
    'OptionalHeader',
    'SectionHeader',
    'ImportEntry',
    'ExportEntry',
    'PEInfo',
    
    # Validator
    'PEValidator'
]