"""
PE File Validator - Kiểm tra tính hợp lệ của PE file
"""

import os
from typing import Tuple, Optional


class PEValidator:
    """Validator cho PE file"""
    
    # Constants
    DOS_MAGIC = b'MZ'
    PE_SIGNATURE = b'PE\x00\x00'
    MIN_FILE_SIZE = 64  # DOS header = 64 bytes
    MAX_FILE_SIZE = 2 * 1024 * 1024 * 1024  # 2GB limit
    
    @staticmethod
    def validate_file_path(file_path: str) -> Tuple[bool, str]:
        """
        Kiểm tra đường dẫn file
        
        Args:
            file_path: Đường dẫn tới file
            
        Returns:
            (is_valid, error_message)
        """
        # Kiểm tra file tồn tại
        if not os.path.exists(file_path):
            return False, f"File không tồn tại: {file_path}"
        
        # Kiểm tra là file (không phải folder)
        if not os.path.isfile(file_path):
            return False, f"Đây không phải file: {file_path}"
        
        # Kiểm tra quyền đọc
        if not os.access(file_path, os.R_OK):
            return False, f"Không có quyền đọc file: {file_path}"
        
        # Kiểm tra kích thước file
        file_size = os.path.getsize(file_path)
        if file_size < PEValidator.MIN_FILE_SIZE:
            return False, f"File quá nhỏ ({file_size} bytes). PE file tối thiểu 64 bytes."
        
        if file_size > PEValidator.MAX_FILE_SIZE:
            return False, f"File quá lớn ({file_size} bytes). Giới hạn 2GB."
        
        return True, ""
    
    @staticmethod
    def validate_dos_header(data: bytes) -> Tuple[bool, str]:
        """
        Kiểm tra DOS Header
        
        Args:
            data: Dữ liệu đầu file (ít nhất 64 bytes)
            
        Returns:
            (is_valid, error_message)
        """
        if len(data) < 64:
            return False, "Dữ liệu không đủ cho DOS Header (cần 64 bytes)"
        
        # Kiểm tra DOS magic "MZ"
        magic = data[0:2]
        if magic != PEValidator.DOS_MAGIC:
            return False, f"DOS magic không hợp lệ: {magic.hex()} (expected 4D5A)"
        
        # Đọc e_lfanew (offset 60, 4 bytes, little endian)
        e_lfanew = int.from_bytes(data[60:64], byteorder='little')
        
        # Kiểm tra e_lfanew hợp lệ
        if e_lfanew < 64:
            return False, f"e_lfanew không hợp lệ: 0x{e_lfanew:08X} (phải >= 64)"
        
        if e_lfanew > 1024 * 1024:  # 1MB limit
            return False, f"e_lfanew quá lớn: 0x{e_lfanew:08X}"
        
        return True, ""
    
    @staticmethod
    def validate_pe_signature(data: bytes, pe_offset: int) -> Tuple[bool, str]:
        """
        Kiểm tra PE Signature
        
        Args:
            data: Dữ liệu file
            pe_offset: Offset của PE header (e_lfanew)
            
        Returns:
            (is_valid, error_message)
        """
        if len(data) < pe_offset + 4:
            return False, "Dữ liệu không đủ để đọc PE signature"
        
        # Kiểm tra PE signature "PE\0\0"
        signature = data[pe_offset:pe_offset+4]
        if signature != PEValidator.PE_SIGNATURE:
            return False, f"PE signature không hợp lệ: {signature.hex()} (expected 50450000)"
        
        return True, ""
    
    @staticmethod
    def validate_coff_header(number_of_sections: int, 
                            size_of_optional_header: int) -> Tuple[bool, str]:
        """
        Kiểm tra COFF Header
        
        Args:
            number_of_sections: Số lượng sections
            size_of_optional_header: Kích thước optional header
            
        Returns:
            (is_valid, error_message)
        """
        # Kiểm tra số sections hợp lý
        if number_of_sections < 0 or number_of_sections > 96:
            return False, f"Số sections không hợp lệ: {number_of_sections} (0-96)"
        
        # Kiểm tra size of optional header
        valid_sizes = [0, 224, 240]  # 0 (object), 224 (PE32), 240 (PE32+)
        if size_of_optional_header not in valid_sizes:
            # Cảnh báo nhưng vẫn cho qua (một số file custom)
            pass
        
        return True, ""
    
    @staticmethod
    def validate_optional_header(magic: int) -> Tuple[bool, str]:
        """
        Kiểm tra Optional Header
        
        Args:
            magic: Magic number (0x10b hoặc 0x20b)
            
        Returns:
            (is_valid, error_message)
        """
        if magic not in [0x10b, 0x20b, 0x107]:  # PE32, PE32+, ROM
            return False, f"Optional Header magic không hợp lệ: 0x{magic:04X}"
        
        return True, ""
    
    @staticmethod
    def validate_section(name: str, virtual_address: int, 
                        virtual_size: int, raw_size: int,
                        raw_ptr: int, file_size: int) -> Tuple[bool, str]:
        """
        Kiểm tra Section Header
        
        Args:
            name: Tên section
            virtual_address: RVA
            virtual_size: Virtual size
            raw_size: Raw data size
            raw_ptr: Pointer to raw data
            file_size: Kích thước file
            
        Returns:
            (is_valid, error_message)
        """
        # Kiểm tra raw pointer không vượt quá file size
        if raw_ptr > 0 and raw_ptr + raw_size > file_size:
            return False, f"Section {name}: raw data vượt quá file size"
        
        # Kiểm tra virtual address hợp lý
        if virtual_address > 0x80000000:  # 2GB limit
            return False, f"Section {name}: virtual address quá lớn"
        
        return True, ""
    
    @staticmethod
    def validate_full_file(file_path: str) -> Tuple[bool, str]:
        """
        Kiểm tra toàn bộ file PE
        
        Args:
            file_path: Đường dẫn file
            
        Returns:
            (is_valid, error_message)
        """
        # 1. Kiểm tra đường dẫn
        is_valid, error = PEValidator.validate_file_path(file_path)
        if not is_valid:
            return False, error
        
        # 2. Đọc file
        try:
            with open(file_path, 'rb') as f:
                data = f.read()
        except Exception as e:
            return False, f"Lỗi khi đọc file: {str(e)}"
        
        # 3. Kiểm tra DOS Header
        is_valid, error = PEValidator.validate_dos_header(data)
        if not is_valid:
            return False, error
        
        # 4. Đọc e_lfanew
        e_lfanew = int.from_bytes(data[60:64], byteorder='little')
        
        # 5. Kiểm tra PE Signature
        is_valid, error = PEValidator.validate_pe_signature(data, e_lfanew)
        if not is_valid:
            return False, error
        
        return True, "File PE hợp lệ"


# ==================== EXAMPLE USAGE ====================
if __name__ == "__main__":
    # Test validator
    test_file = "C:\\Windows\\System32\\notepad.exe"
    
    validator = PEValidator()
    is_valid, message = validator.validate_full_file(test_file)
    
    if is_valid:
        print(f"✅ {message}")
    else:
        print(f"❌ {message}")