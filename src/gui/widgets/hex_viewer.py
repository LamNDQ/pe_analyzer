"""
Hex Viewer Widget - Display binary data in hex format
"""

from PyQt5.QtWidgets import QTextEdit, QWidget, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton
from PyQt5.QtGui import QFont, QTextCursor
from PyQt5.QtCore import Qt
from ...utils.formatter import HexFormatter


class HexViewerWidget(QWidget):
    """Custom widget for hex viewing"""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.data = b''
        self.base_offset = 0
        self.bytes_per_line = 16
        
        self.init_ui()
    
    def init_ui(self):
        """Initialize UI"""
        layout = QVBoxLayout(self)
        
        # Control panel
        control_layout = QHBoxLayout()
        
        # Offset input
        control_layout.addWidget(QLabel("Jump to offset:"))
        self.offset_input = QLineEdit()
        self.offset_input.setPlaceholderText("0x00000000")
        self.offset_input.setMaximumWidth(150)
        self.offset_input.returnPressed.connect(self.jump_to_offset)
        control_layout.addWidget(self.offset_input)
        
        # Jump button
        btn_jump = QPushButton("Go")
        btn_jump.clicked.connect(self.jump_to_offset)
        btn_jump.setMaximumWidth(60)
        control_layout.addWidget(btn_jump)
        
        control_layout.addStretch()
        
        # Info label
        self.info_label = QLabel("No data loaded")
        control_layout.addWidget(self.info_label)
        
        layout.addLayout(control_layout)
        
        # Hex text display
        self.text_display = QTextEdit()
        self.text_display.setReadOnly(True)
        self.text_display.setFont(QFont("Courier New", 9))
        self.text_display.setLineWrapMode(QTextEdit.NoWrap)
        layout.addWidget(self.text_display)
    
    def load_data(self, data: bytes, offset: int = 0):
        """
        Load binary data to display
        
        Args:
            data: Binary data
            offset: Base offset for display
        """
        self.data = data
        self.base_offset = offset
        self.display_hex()
        self.update_info()
    
    def display_hex(self):
        """Display hex dump"""
        if not self.data:
            self.text_display.setText("No data to display")
            return
        
        hex_dump = HexFormatter.format_hex_dump(
            self.data, 
            self.base_offset,
            self.bytes_per_line
        )
        self.text_display.setText(hex_dump)
    
    def update_info(self):
        """Update info label"""
        if self.data:
            size = len(self.data)
            self.info_label.setText(
                f"Size: {size} bytes | "
                f"Offset: 0x{self.base_offset:08X} - 0x{self.base_offset + size:08X}"
            )
        else:
            self.info_label.setText("No data loaded")
    
    def jump_to_offset(self):
        """Jump to specific offset"""
        offset_text = self.offset_input.text().strip()
        
        if not offset_text:
            return
        
        try:
            # Parse hex or decimal
            if offset_text.startswith('0x') or offset_text.startswith('0X'):
                target_offset = int(offset_text, 16)
            else:
                target_offset = int(offset_text)
            
            # Calculate line number
            if target_offset >= self.base_offset:
                relative_offset = target_offset - self.base_offset
                line_number = relative_offset // self.bytes_per_line
                
                # Move cursor to that line
                cursor = self.text_display.textCursor()
                cursor.movePosition(QTextCursor.Start)
                cursor.movePosition(QTextCursor.Down, QTextCursor.MoveAnchor, line_number)
                self.text_display.setTextCursor(cursor)
                self.text_display.ensureCursorVisible()
            
        except ValueError:
            pass
    
    def clear(self):
        """Clear display"""
        self.data = b''
        self.base_offset = 0
        self.text_display.clear()
        self.offset_input.clear()
        self.update_info()