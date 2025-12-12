"""
PE Parser Core Module - Version hoàn chỉnh với error handling
Phân tích cấu trúc PE Header của file thực thi Windows
"""

import pefile
import struct
import os
from typing import Dict, List, Optional, Tuple
from .pe_structures import (
    DOSHeader, COFFHeader, OptionalHeader, SectionHeader,
    ImportEntry, ExportEntry, PEInfo
)
from .validator import PEValidator


class PEParserError(Exception):
    """Custom exception cho PE Parser"""
    pass


class PEParser:
    """
    Class chính để parse PE file
    """
    
    def __init__(self, file_path: str):
        """
        Khởi tạo parser với đường dẫn file
        
        Args:
            file_path: Đường dẫn tới PE file
        """
        self.file_path = file_path
        self.pe = None
        self.is_loaded = False
        self.error_message = ""
        self.pe_info = None
        
    def load(self) -> bool:
        """
        Load và validate PE file
        
        Returns:
            True nếu file hợp lệ, False nếu không
        """
        try:
            # Validate file trước
            is_valid, error = PEValidator.validate_full_file(self.file_path)
            if not is_valid:
                self.error_message = error
                return False
            
            # Load PE file bằng pefile
            self.pe = pefile.PE(self.file_path, fast_load=False)
            
            # Parse toàn bộ thông tin
            self.pe_info = self._parse_all()
            
            self.is_loaded = True
            return True
            
        except pefile.PEFormatError as e:
            self.error_message = f"Invalid PE format: {str(e)}"
            return False
        except FileNotFoundError:
            self.error_message = f"File not found: {self.file_path}"
            return False
        except PermissionError:
            self.error_message = f"Permission denied: {self.file_path}"
            return False
        except Exception as e:
            self.error_message = f"Unknown error: {str(e)}"
            return False
    
    def _parse_all(self) -> PEInfo:
        """Parse toàn bộ PE file thành PEInfo object"""
        if not self.pe:
            raise PEParserError("PE not loaded")
        
        file_size = os.path.getsize(self.file_path)
        
        return PEInfo(
            file_path=self.file_path,
            file_size=file_size,
            dos_header=self._parse_dos_header(),
            coff_header=self._parse_coff_header(),
            optional_header=self._parse_optional_header(),
            sections=self._parse_sections(),
            imports=self._parse_imports(),
            exports=self._parse_exports()
        )
    
    def _parse_dos_header(self) -> DOSHeader:
        """Parse DOS Header"""
        dos = self.pe.DOS_HEADER
        
        return DOSHeader(
            e_magic=dos.e_magic,
            e_cblp=dos.e_cblp,
            e_cp=dos.e_cp,
            e_crlc=dos.e_crlc,
            e_cparhdr=dos.e_cparhdr,
            e_minalloc=dos.e_minalloc,
            e_maxalloc=dos.e_maxalloc,
            e_ss=dos.e_ss,
            e_sp=dos.e_sp,
            e_csum=dos.e_csum,
            e_ip=dos.e_ip,
            e_cs=dos.e_cs,
            e_lfarlc=dos.e_lfarlc,
            e_ovno=dos.e_ovno,
            e_res=[dos.e_res[i] for i in range(4)],
            e_oemid=dos.e_oemid,
            e_oeminfo=dos.e_oeminfo,
            e_res2=[dos.e_res2[i] for i in range(10)],
            e_lfanew=dos.e_lfanew
        )
    
    def _parse_coff_header(self) -> COFFHeader:
        """Parse COFF Header"""
        fh = self.pe.FILE_HEADER
        
        return COFFHeader(
            machine=fh.Machine,
            number_of_sections=fh.NumberOfSections,
            time_date_stamp=fh.TimeDateStamp,
            pointer_to_symbol_table=fh.PointerToSymbolTable,
            number_of_symbols=fh.NumberOfSymbols,
            size_of_optional_header=fh.SizeOfOptionalHeader,
            characteristics=fh.Characteristics
        )
    
    def _parse_optional_header(self) -> Optional[OptionalHeader]:
        """Parse Optional Header"""
        if not hasattr(self.pe, 'OPTIONAL_HEADER'):
            return None
        
        opt = self.pe.OPTIONAL_HEADER
        
        # Helper function to safely get attributes
        def safe_getattr(obj, attr, default=0):
            try:
                return getattr(obj, attr, default)
            except AttributeError:
                return default
        
        # PE32 có BaseOfData, PE32+ không có
        base_of_data = safe_getattr(opt, 'BaseOfData', None)
        
        return OptionalHeader(
            magic=safe_getattr(opt, 'Magic'),
            major_linker_version=safe_getattr(opt, 'MajorLinkerVersion'),
            minor_linker_version=safe_getattr(opt, 'MinorLinkerVersion'),
            size_of_code=safe_getattr(opt, 'SizeOfCode'),
            size_of_initialized_data=safe_getattr(opt, 'SizeOfInitializedData'),
            size_of_uninitialized_data=safe_getattr(opt, 'SizeOfUninitializedData'),
            address_of_entry_point=safe_getattr(opt, 'AddressOfEntryPoint'),
            base_of_code=safe_getattr(opt, 'BaseOfCode'),
            base_of_data=base_of_data,
            image_base=safe_getattr(opt, 'ImageBase'),
            section_alignment=safe_getattr(opt, 'SectionAlignment'),
            file_alignment=safe_getattr(opt, 'FileAlignment'),
            major_os_version=safe_getattr(opt, 'MajorOperatingSystemVersion'),
            minor_os_version=safe_getattr(opt, 'MinorOperatingSystemVersion'),
            major_image_version=safe_getattr(opt, 'MajorImageVersion'),
            minor_image_version=safe_getattr(opt, 'MinorImageVersion'),
            major_subsystem_version=safe_getattr(opt, 'MajorSubsystemVersion'),
            minor_subsystem_version=safe_getattr(opt, 'MinorSubsystemVersion'),
            win32_version_value=safe_getattr(opt, 'Win32VersionValue', 0),
            size_of_image=safe_getattr(opt, 'SizeOfImage'),
            size_of_headers=safe_getattr(opt, 'SizeOfHeaders'),
            checksum=safe_getattr(opt, 'CheckSum'),
            subsystem=safe_getattr(opt, 'Subsystem'),
            dll_characteristics=safe_getattr(opt, 'DllCharacteristics'),
            size_of_stack_reserve=safe_getattr(opt, 'SizeOfStackReserve'),
            size_of_stack_commit=safe_getattr(opt, 'SizeOfStackCommit'),
            size_of_heap_reserve=safe_getattr(opt, 'SizeOfHeapReserve'),
            size_of_heap_commit=safe_getattr(opt, 'SizeOfHeapCommit'),
            loader_flags=safe_getattr(opt, 'LoaderFlags'),
            number_of_rva_and_sizes=safe_getattr(opt, 'NumberOfRvaAndSizes')
        )
    
    def _parse_sections(self) -> List[SectionHeader]:
        """Parse Section Table"""
        sections = []
        
        for section in self.pe.sections:
            # Parse section name
            name = section.Name.decode('utf-8', errors='ignore').rstrip('\x00')
            
            # Calculate entropy
            entropy = section.get_entropy()
            
            sections.append(SectionHeader(
                name=name,
                virtual_size=section.Misc_VirtualSize,
                virtual_address=section.VirtualAddress,
                size_of_raw_data=section.SizeOfRawData,
                pointer_to_raw_data=section.PointerToRawData,
                pointer_to_relocations=section.PointerToRelocations,
                pointer_to_linenumbers=section.PointerToLinenumbers,
                number_of_relocations=section.NumberOfRelocations,
                number_of_linenumbers=section.NumberOfLinenumbers,
                characteristics=section.Characteristics,
                entropy=entropy
            ))
        
        return sections
    
    def _parse_imports(self) -> List[ImportEntry]:
        """Parse Import Table"""
        imports = []
        
        if not hasattr(self.pe, 'DIRECTORY_ENTRY_IMPORT'):
            return imports
        
        try:
            for entry in self.pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode('utf-8', errors='ignore')
                functions = []
                
                for imp in entry.imports:
                    if imp.name:
                        func_name = imp.name.decode('utf-8', errors='ignore')
                    else:
                        func_name = f"Ordinal_{imp.ordinal}"
                    functions.append(func_name)
                
                imports.append(ImportEntry(
                    dll_name=dll_name,
                    functions=functions
                ))
        except Exception as e:
            # Import table có thể bị corrupt
            pass
        
        return imports
    
    def _parse_exports(self) -> List[ExportEntry]:
        """Parse Export Table"""
        exports = []
        
        if not hasattr(self.pe, 'DIRECTORY_ENTRY_EXPORT'):
            return exports
        
        try:
            for exp in self.pe.DIRECTORY_ENTRY_EXPORT.symbols:
                name = ""
                if exp.name:
                    name = exp.name.decode('utf-8', errors='ignore')
                
                exports.append(ExportEntry(
                    name=name,
                    ordinal=exp.ordinal,
                    address=exp.address
                ))
        except Exception as e:
            pass
        
        return exports
    
    def get_pe_info(self) -> Optional[PEInfo]:
        """Lấy PEInfo object"""
        return self.pe_info
    
    def rva_to_offset(self, rva: int) -> Optional[int]:
        """
        Chuyển đổi RVA sang File Offset
        
        Args:
            rva: Relative Virtual Address
            
        Returns:
            File offset hoặc None nếu không tìm thấy
        """
        if not self.is_loaded:
            return None
        
        try:
            return self.pe.get_offset_from_rva(rva)
        except:
            return None
    
    def offset_to_rva(self, offset: int) -> Optional[int]:
        """
        Chuyển đổi File Offset sang RVA
        
        Args:
            offset: File offset
            
        Returns:
            RVA hoặc None nếu không tìm thấy
        """
        if not self.is_loaded:
            return None
        
        try:
            return self.pe.get_rva_from_offset(offset)
        except:
            return None
    
    def read_bytes(self, offset: int, size: int) -> Optional[bytes]:
        """
        Đọc bytes từ file tại offset
        
        Args:
            offset: File offset
            size: Số bytes cần đọc
            
        Returns:
            Bytes data hoặc None
        """
        if not self.is_loaded:
            return None
        
        try:
            return self.pe.get_data(offset, size)
        except:
            return None
    
    def get_hex_dump(self, offset: int, size: int = 256) -> str:
        """
        Lấy hex dump tại offset
        
        Args:
            offset: File offset
            size: Số bytes
            
        Returns:
            Hex dump string
        """
        data = self.read_bytes(offset, size)
        if not data:
            return ""
        
        lines = []
        for i in range(0, len(data), 16):
            chunk = data[i:i+16]
            
            # Hex part
            hex_part = ' '.join(f'{b:02X}' for b in chunk)
            hex_part = hex_part.ljust(48)  # 16*3 = 48
            
            # ASCII part
            ascii_part = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
            
            lines.append(f"{offset+i:08X}:  {hex_part}  {ascii_part}")
        
        return '\n'.join(lines)
    
    def close(self):
        """Đóng file và giải phóng memory"""
        if self.pe:
            self.pe.close()
            self.pe = None
            self.is_loaded = False


# ==================== USAGE EXAMPLE ====================
if __name__ == "__main__":
    import sys
    
    if len(sys.argv) > 1:
        file_path = sys.argv[1]
    else:
        file_path = "C:\\Windows\\System32\\notepad.exe"
    
    print(f"Analyzing: {file_path}\n")
    
    parser = PEParser(file_path)
    
    if parser.load():
        info = parser.get_pe_info()
        
        print("="*60)
        print("FILE INFO")
        print("="*60)
        print(f"Path: {info.file_path}")
        print(f"Size: {info.file_size:,} bytes")
        print(f"Type: {info.file_type}")
        print(f"Architecture: {info.architecture}")
        
        print("\n" + "="*60)
        print("DOS HEADER")
        print("="*60)
        dos = info.dos_header
        print(f"Magic: {dos.magic_string} (0x{dos.e_magic:04X})")
        print(f"PE Offset: 0x{dos.e_lfanew:08X}")
        
        print("\n" + "="*60)
        print("COFF HEADER")
        print("="*60)
        coff = info.coff_header
        print(f"Machine: {coff.machine_name}")
        print(f"Sections: {coff.number_of_sections}")
        print(f"Timestamp: {coff.timestamp}")
        print(f"Characteristics: {', '.join(coff.characteristics_list)}")
        
        print("\n" + "="*60)
        print("OPTIONAL HEADER")
        print("="*60)
        opt = info.optional_header
        print(f"Magic: {opt.magic_string}")
        print(f"Entry Point: 0x{opt.address_of_entry_point:08X}")
        print(f"Image Base: 0x{opt.image_base:016X}")
        print(f"Subsystem: {opt.subsystem_name}")
        print(f"DLL Characteristics: {', '.join(opt.dll_characteristics_list)}")
        
        print("\n" + "="*60)
        print("SECTIONS")
        print("="*60)
        for sec in info.sections:
            print(f"{sec.name:10} | RVA: 0x{sec.virtual_address:08X} | "
                  f"Size: {sec.virtual_size:8} | Entropy: {sec.entropy:.2f} | {sec.permissions}")
        
        print("\n" + "="*60)
        print(f"IMPORTS ({len(info.imports)} DLLs)")
        print("="*60)
        for imp in info.imports[:5]:  # Show first 5
            print(f"{imp.dll_name}: {imp.function_count} functions")
        
        if len(info.exports) > 0:
            print("\n" + "="*60)
            print(f"EXPORTS ({len(info.exports)} functions)")
            print("="*60)
            for exp in info.exports[:10]:  # Show first 10
                print(f"  - {exp.name}")
        
        parser.close()
    else:
        print(f"❌ Error: {parser.error_message}")