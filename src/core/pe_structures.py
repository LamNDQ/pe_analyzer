"""
PE Structures - Data classes cho các cấu trúc PE
"""

from dataclasses import dataclass, field
from typing import List, Optional
from datetime import datetime


@dataclass
class DOSHeader:
    """DOS Header (IMAGE_DOS_HEADER)"""
    e_magic: int                    # Magic number (0x5A4D = "MZ")
    e_cblp: int                     # Bytes on last page
    e_cp: int                       # Pages in file
    e_crlc: int                     # Relocations
    e_cparhdr: int                  # Size of header in paragraphs
    e_minalloc: int                 # Minimum extra paragraphs
    e_maxalloc: int                 # Maximum extra paragraphs
    e_ss: int                       # Initial SS value
    e_sp: int                       # Initial SP value
    e_csum: int                     # Checksum
    e_ip: int                       # Initial IP value
    e_cs: int                       # Initial CS value
    e_lfarlc: int                   # File address of relocation table
    e_ovno: int                     # Overlay number
    e_res: List[int] = field(default_factory=list)     # Reserved (4 words)
    e_oemid: int = 0                # OEM identifier
    e_oeminfo: int = 0              # OEM information
    e_res2: List[int] = field(default_factory=list)    # Reserved (10 words)
    e_lfanew: int = 0               # Offset to PE header
    
    @property
    def magic_string(self) -> str:
        """Chuyển magic number thành string"""
        return chr(self.e_magic & 0xFF) + chr((self.e_magic >> 8) & 0xFF)
    
    @property
    def is_valid(self) -> bool:
        """Kiểm tra magic number có hợp lệ"""
        return self.magic_string == "MZ"


@dataclass
class COFFHeader:
    """COFF File Header (IMAGE_FILE_HEADER)"""
    machine: int                    # Machine type
    number_of_sections: int         # Số lượng sections
    time_date_stamp: int            # Timestamp tạo file
    pointer_to_symbol_table: int    # Offset to symbol table (deprecated)
    number_of_symbols: int          # Number of symbols (deprecated)
    size_of_optional_header: int    # Size of optional header
    characteristics: int            # File characteristics flags
    
    MACHINE_TYPES = {
        0x14c: "IMAGE_FILE_MACHINE_I386",
        0x8664: "IMAGE_FILE_MACHINE_AMD64",
        0x1c0: "IMAGE_FILE_MACHINE_ARM",
        0xaa64: "IMAGE_FILE_MACHINE_ARM64",
        0x1c4: "IMAGE_FILE_MACHINE_ARMNT",
    }
    
    CHARACTERISTICS_FLAGS = {
        0x0001: "RELOCS_STRIPPED",
        0x0002: "EXECUTABLE_IMAGE",
        0x0004: "LINE_NUMS_STRIPPED",
        0x0008: "LOCAL_SYMS_STRIPPED",
        0x0010: "AGGRESSIVE_WS_TRIM",
        0x0020: "LARGE_ADDRESS_AWARE",
        0x0080: "BYTES_REVERSED_LO",
        0x0100: "32BIT_MACHINE",
        0x0200: "DEBUG_STRIPPED",
        0x0400: "REMOVABLE_RUN_FROM_SWAP",
        0x0800: "NET_RUN_FROM_SWAP",
        0x1000: "SYSTEM",
        0x2000: "DLL",
        0x4000: "UP_SYSTEM_ONLY",
        0x8000: "BYTES_REVERSED_HI",
    }
    
    @property
    def machine_name(self) -> str:
        """Lấy tên machine type"""
        return self.MACHINE_TYPES.get(self.machine, f"Unknown (0x{self.machine:04X})")
    
    @property
    def timestamp(self) -> datetime:
        """Chuyển timestamp thành datetime"""
        return datetime.fromtimestamp(self.time_date_stamp)
    
    @property
    def characteristics_list(self) -> List[str]:
        """Parse characteristics flags thành list"""
        flags = []
        for flag, name in self.CHARACTERISTICS_FLAGS.items():
            if self.characteristics & flag:
                flags.append(name)
        return flags
    
    @property
    def is_exe(self) -> bool:
        return bool(self.characteristics & 0x0002)
    
    @property
    def is_dll(self) -> bool:
        return bool(self.characteristics & 0x2000)


@dataclass
class OptionalHeader:
    """Optional Header (IMAGE_OPTIONAL_HEADER)"""
    magic: int                          # PE32 (0x10b) or PE32+ (0x20b)
    major_linker_version: int
    minor_linker_version: int
    size_of_code: int
    size_of_initialized_data: int
    size_of_uninitialized_data: int
    address_of_entry_point: int         # RVA của entry point
    base_of_code: int
    base_of_data: Optional[int] = None  # Chỉ có trong PE32
    
    # Windows-specific fields
    image_base: int = 0
    section_alignment: int = 0
    file_alignment: int = 0
    major_os_version: int = 0
    minor_os_version: int = 0
    major_image_version: int = 0
    minor_image_version: int = 0
    major_subsystem_version: int = 0
    minor_subsystem_version: int = 0
    win32_version_value: int = 0
    size_of_image: int = 0
    size_of_headers: int = 0
    checksum: int = 0
    subsystem: int = 0
    dll_characteristics: int = 0
    size_of_stack_reserve: int = 0
    size_of_stack_commit: int = 0
    size_of_heap_reserve: int = 0
    size_of_heap_commit: int = 0
    loader_flags: int = 0
    number_of_rva_and_sizes: int = 0
    
    SUBSYSTEMS = {
        0: "UNKNOWN",
        1: "NATIVE",
        2: "WINDOWS_GUI",
        3: "WINDOWS_CUI",
        5: "OS2_CUI",
        7: "POSIX_CUI",
        9: "WINDOWS_CE_GUI",
        10: "EFI_APPLICATION",
        11: "EFI_BOOT_SERVICE_DRIVER",
        12: "EFI_RUNTIME_DRIVER",
        13: "EFI_ROM",
        14: "XBOX",
        16: "WINDOWS_BOOT_APPLICATION",
    }
    
    DLL_CHARACTERISTICS_FLAGS = {
        0x0020: "HIGH_ENTROPY_VA",
        0x0040: "DYNAMIC_BASE",
        0x0080: "FORCE_INTEGRITY",
        0x0100: "NX_COMPAT",
        0x0200: "NO_ISOLATION",
        0x0400: "NO_SEH",
        0x0800: "NO_BIND",
        0x1000: "APPCONTAINER",
        0x2000: "WDM_DRIVER",
        0x4000: "GUARD_CF",
        0x8000: "TERMINAL_SERVER_AWARE",
    }
    
    @property
    def is_pe32_plus(self) -> bool:
        """Kiểm tra là PE32+ (64-bit)"""
        return self.magic == 0x20b
    
    @property
    def magic_string(self) -> str:
        if self.magic == 0x10b:
            return "PE32"
        elif self.magic == 0x20b:
            return "PE32+"
        return f"Unknown (0x{self.magic:04X})"
    
    @property
    def subsystem_name(self) -> str:
        return self.SUBSYSTEMS.get(self.subsystem, f"Unknown ({self.subsystem})")
    
    @property
    def dll_characteristics_list(self) -> List[str]:
        flags = []
        for flag, name in self.DLL_CHARACTERISTICS_FLAGS.items():
            if self.dll_characteristics & flag:
                flags.append(name)
        return flags


@dataclass
class SectionHeader:
    """Section Header (IMAGE_SECTION_HEADER)"""
    name: str                       # Section name (.text, .data, ...)
    virtual_size: int               # Size in memory
    virtual_address: int            # RVA
    size_of_raw_data: int           # Size in file
    pointer_to_raw_data: int        # File offset
    pointer_to_relocations: int
    pointer_to_linenumbers: int
    number_of_relocations: int
    number_of_linenumbers: int
    characteristics: int            # Section flags
    entropy: float = 0.0            # Entropy value (tính sau)
    
    CHARACTERISTICS_FLAGS = {
        0x00000020: "CNT_CODE",
        0x00000040: "CNT_INITIALIZED_DATA",
        0x00000080: "CNT_UNINITIALIZED_DATA",
        0x00000200: "LNK_INFO",
        0x00000800: "LNK_REMOVE",
        0x00001000: "LNK_COMDAT",
        0x00004000: "NO_DEFER_SPEC_EXC",
        0x00008000: "GPREL",
        0x00100000: "ALIGN_1BYTES",
        0x00200000: "ALIGN_2BYTES",
        0x00300000: "ALIGN_4BYTES",
        0x00400000: "ALIGN_8BYTES",
        0x00500000: "ALIGN_16BYTES",
        0x00600000: "ALIGN_32BYTES",
        0x00700000: "ALIGN_64BYTES",
        0x00800000: "ALIGN_128BYTES",
        0x00900000: "ALIGN_256BYTES",
        0x00A00000: "ALIGN_512BYTES",
        0x00B00000: "ALIGN_1024BYTES",
        0x00C00000: "ALIGN_2048BYTES",
        0x00D00000: "ALIGN_4096BYTES",
        0x00E00000: "ALIGN_8192BYTES",
        0x01000000: "LNK_NRELOC_OVFL",
        0x02000000: "MEM_DISCARDABLE",
        0x04000000: "MEM_NOT_CACHED",
        0x08000000: "MEM_NOT_PAGED",
        0x10000000: "MEM_SHARED",
        0x20000000: "MEM_EXECUTE",
        0x40000000: "MEM_READ",
        0x80000000: "MEM_WRITE",
    }
    
    @property
    def characteristics_list(self) -> List[str]:
        flags = []
        for flag, name in self.CHARACTERISTICS_FLAGS.items():
            if self.characteristics & flag:
                flags.append(name)
        return flags
    
    @property
    def is_executable(self) -> bool:
        return bool(self.characteristics & 0x20000000)
    
    @property
    def is_writable(self) -> bool:
        return bool(self.characteristics & 0x80000000)
    
    @property
    def is_readable(self) -> bool:
        return bool(self.characteristics & 0x40000000)
    
    @property
    def permissions(self) -> str:
        """Trả về chuỗi permissions dạng rwx"""
        r = 'r' if self.is_readable else '-'
        w = 'w' if self.is_writable else '-'
        x = 'x' if self.is_executable else '-'
        return f"{r}{w}{x}"


@dataclass
class ImportEntry:
    """Import entry (DLL + functions)"""
    dll_name: str
    functions: List[str] = field(default_factory=list)
    
    @property
    def function_count(self) -> int:
        return len(self.functions)


@dataclass
class ExportEntry:
    """Export entry"""
    name: str
    ordinal: int
    address: int


@dataclass
class PEInfo:
    """Tổng hợp thông tin PE file"""
    file_path: str
    file_size: int
    dos_header: Optional[DOSHeader] = None
    coff_header: Optional[COFFHeader] = None
    optional_header: Optional[OptionalHeader] = None
    sections: List[SectionHeader] = field(default_factory=list)
    imports: List[ImportEntry] = field(default_factory=list)
    exports: List[ExportEntry] = field(default_factory=list)
    
    @property
    def is_valid_pe(self) -> bool:
        """Kiểm tra có phải PE file hợp lệ"""
        return (self.dos_header is not None and 
                self.dos_header.is_valid and
                self.coff_header is not None)
    
    @property
    def architecture(self) -> str:
        """Lấy kiến trúc (x86/x64)"""
        if self.optional_header:
            return "x64" if self.optional_header.is_pe32_plus else "x86"
        return "Unknown"
    
    @property
    def file_type(self) -> str:
        """Lấy loại file (EXE/DLL)"""
        if self.coff_header:
            if self.coff_header.is_dll:
                return "DLL"
            elif self.coff_header.is_exe:
                return "EXE"
        return "Unknown"