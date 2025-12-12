"""
PE Analyzer - Main GUI Application (Hoàn chỉnh)
Giao diện phân tích PE file với PyQt5
"""

import sys
import os
from PyQt5.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QPushButton, QTreeWidget, QTreeWidgetItem, QTableWidget, 
    QTableWidgetItem, QFileDialog, QSplitter, QTabWidget,
    QTextEdit, QLabel, QMessageBox, QProgressBar, QHeaderView,
    QStatusBar
)
from PyQt5.QtCore import Qt, QThread, pyqtSignal
from PyQt5.QtGui import QFont, QColor

# Import từ project modules
try:
    from ..core.pe_parser import PEParser
    from ..core.pe_structures import PEInfo
    from ..utils.formatter import DataFormatter, HexFormatter
    from ..utils.exporter import JSONExporter, TextExporter
    from ..utils.logger import app_logger
    from .widgets.hex_viewer import HexViewerWidget
except ImportError:
    # Fallback for absolute imports
    try:
        from src.core.pe_parser import PEParser
        from src.core.pe_structures import PEInfo
        from src.utils.formatter import DataFormatter, HexFormatter
        from src.utils.exporter import JSONExporter, TextExporter
        from src.utils.logger import app_logger
        from src.gui.widgets.hex_viewer import HexViewerWidget
    except ImportError:
        print("Warning: Running in standalone mode")


class LoadPEThread(QThread):
    """Thread để load PE file không blocking UI"""
    finished = pyqtSignal(bool, str)
    
    def __init__(self, parser):
        super().__init__()
        self.parser = parser
    
    def run(self):
        success = self.parser.load()
        message = "" if success else self.parser.error_message
        self.finished.emit(success, message)


class PEAnalyzerGUI(QMainWindow):
    def __init__(self):
        super().__init__()
        self.parser = None
        self.pe_info = None
        self.current_file = ""
        
        self.init_ui()
        self.apply_styles()
        
        # Logger
        try:
            self.logger = app_logger
        except:
            self.logger = None
        
    def init_ui(self):
        """Khởi tạo giao diện"""
        self.setWindowTitle("PE Analyzer - Phân Tích PE Header")
        self.setGeometry(100, 100, 1400, 900)
        
        # Central widget
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        main_layout = QVBoxLayout(central_widget)
        
        # === TOOLBAR ===
        toolbar_layout = QHBoxLayout()
        
        self.btn_open = QPushButton("📂 Open PE File")
        self.btn_open.clicked.connect(self.open_file)
        self.btn_open.setFixedHeight(40)
        self.btn_open.setToolTip("Open a PE file for analysis")
        
        self.btn_export = QPushButton("💾 Export Report")
        self.btn_export.clicked.connect(self.export_report)
        self.btn_export.setEnabled(False)
        self.btn_export.setFixedHeight(40)
        self.btn_export.setToolTip("Export analysis to JSON/TXT")
        
        self.btn_clear = QPushButton("🗑️ Clear")
        self.btn_clear.clicked.connect(self.clear_all)
        self.btn_clear.setFixedHeight(40)
        self.btn_clear.setToolTip("Clear all data")
        
        self.lbl_file = QLabel("No file loaded")
        self.lbl_file.setStyleSheet("color: #888; font-style: italic;")
        
        toolbar_layout.addWidget(self.btn_open)
        toolbar_layout.addWidget(self.btn_export)
        toolbar_layout.addWidget(self.btn_clear)
        toolbar_layout.addStretch()
        toolbar_layout.addWidget(self.lbl_file)
        
        main_layout.addLayout(toolbar_layout)
        
        # Progress bar
        self.progress_bar = QProgressBar()
        self.progress_bar.setVisible(False)
        main_layout.addWidget(self.progress_bar)
        
        # === MAIN CONTENT: Splitter ===
        splitter = QSplitter(Qt.Horizontal)
        
        # LEFT: TreeView
        self.tree_structure = QTreeWidget()
        self.tree_structure.setHeaderLabel("PE Structure")
        self.tree_structure.setMinimumWidth(300)
        self.tree_structure.itemClicked.connect(self.on_tree_item_clicked)
        splitter.addWidget(self.tree_structure)
        
        # RIGHT: Tab widget
        self.tab_widget = QTabWidget()
        
        # Tab 1: Details
        self.table_details = QTableWidget()
        self.table_details.setColumnCount(2)
        self.table_details.setHorizontalHeaderLabels(["Field", "Value"])
        self.table_details.horizontalHeader().setStretchLastSection(True)
        self.table_details.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table_details.setAlternatingRowColors(True)
        self.tab_widget.addTab(self.table_details, "📋 Details")
        
        # Tab 2: Hex Viewer
        self.hex_viewer = HexViewerWidget()
        self.tab_widget.addTab(self.hex_viewer, "🔍 Hex Viewer")
        
        # Tab 3: Imports
        self.table_imports = QTableWidget()
        self.table_imports.setColumnCount(2)
        self.table_imports.setHorizontalHeaderLabels(["DLL", "Function Count"])
        self.table_imports.horizontalHeader().setStretchLastSection(True)
        self.table_imports.setAlternatingRowColors(True)
        self.table_imports.itemClicked.connect(self.on_import_clicked)
        self.tab_widget.addTab(self.table_imports, "📦 Imports")
        
        # Tab 4: Exports
        self.list_exports = QTextEdit()
        self.list_exports.setReadOnly(True)
        self.list_exports.setFont(QFont("Courier New", 9))
        self.tab_widget.addTab(self.list_exports, "📤 Exports")
        
        splitter.addWidget(self.tab_widget)
        splitter.setStretchFactor(1, 2)
        
        main_layout.addWidget(splitter)
        
        # === STATUS BAR ===
        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        self.status_bar.showMessage("Ready")
    
    def apply_styles(self):
        """Áp dụng dark theme"""
        self.setStyleSheet("""
    QMainWindow { 
        background-color: #2b2b2b; 
    } 
    QWidget { 
        background-color: #2b2b2b; color: #e0e0e0; font-size: 11px; 
    }
    QPushButton {
        background-color: #3c3c3c;
        border: 1px solid #555;
        border-radius: 4px;
        padding: 8px 16px;
        color: #e0e0e0;
    }                          
    QTableWidget {
        alternate-background-color: #e8e8e8;   /* hàng chẵn */
        background-color: #1e1e1e;             /* hàng lẻ */
        color: #e0e0e0;
    }
    QTableWidget::item {
        color: #e0e0e0; /* mặc định cho hàng lẻ */
    }
    QTableWidget::item:alternate {
        color: #000000; /* chữ đen cho hàng chẵn */
    }
    QTableWidget::item:hover {
        background-color: #3a3a3a;
        color: #ffffff;
    }
    QTableWidget::item:selected {
        background-color: #4a9eff;
        color: #000000;
    }
    """)

        self.table_details.setAlternatingRowColors(True)
    
    def open_file(self):
        """Mở file PE"""
        file_path, _ = QFileDialog.getOpenFileName(
            self, "Select PE File", "", 
            "Executable Files (*.exe *.dll *.sys);;All Files (*.*)"
        )
        
        if not file_path:
            return
        
        self.current_file = file_path
        self.lbl_file.setText(f"Loading: {os.path.basename(file_path)}")
        self.status_bar.showMessage("Loading PE file...")
        self.progress_bar.setVisible(True)
        self.progress_bar.setRange(0, 0)
        
        # Load PE trong thread
        self.parser = PEParser(file_path)
        self.load_thread = LoadPEThread(self.parser)
        self.load_thread.finished.connect(self.on_pe_loaded)
        self.load_thread.start()
    
    def on_pe_loaded(self, success: bool, error: str):
        """Callback khi load xong PE"""
        self.progress_bar.setVisible(False)
        
        if not success:
            QMessageBox.critical(self, "Error", f"Failed to load PE file:\n{error}")
            self.lbl_file.setText("No file loaded")
            self.status_bar.showMessage("Load failed")
            if self.logger:
                self.logger.error(f"Failed to load {self.current_file}: {error}")
            return
        
        # Lấy PE info
        self.pe_info = self.parser.get_pe_info()
        
        filename = os.path.basename(self.current_file)
        self.lbl_file.setText(f"File: {filename} ({self.pe_info.file_type}, {self.pe_info.architecture})")
        self.status_bar.showMessage(f"Loaded: {filename}")
        self.btn_export.setEnabled(True)
        
        if self.logger:
            self.logger.info(f"Successfully loaded {self.current_file}")
        
        # Populate data
        self.populate_tree()
        self.load_dos_header()
    
    def populate_tree(self):
        """Tạo cây cấu trúc PE"""
        self.tree_structure.clear()
        
        filename = os.path.basename(self.current_file)
        root = QTreeWidgetItem(self.tree_structure, ["📄 " + filename])
        root.setExpanded(True)
        
        # DOS Header
        dos_item = QTreeWidgetItem(root, ["📜 DOS Header"])
        dos_item.setData(0, Qt.UserRole, "dos_header")
        
        # NT Headers
        nt_item = QTreeWidgetItem(root, ["📋 NT Headers"])
        nt_item.setExpanded(True)
        
        coff_item = QTreeWidgetItem(nt_item, ["⚙️ COFF Header"])
        coff_item.setData(0, Qt.UserRole, "coff_header")
        
        opt_item = QTreeWidgetItem(nt_item, ["⚡ Optional Header"])
        opt_item.setData(0, Qt.UserRole, "optional_header")
        
        # Sections
        sections_item = QTreeWidgetItem(root, ["📁 Sections"])
        sections_item.setExpanded(True)
        
        for section in self.pe_info.sections:
            sec_item = QTreeWidgetItem(sections_item, [f"  {section.name}"])
            sec_item.setData(0, Qt.UserRole, f"section_{section.name}")
        
        # Directories
        dir_item = QTreeWidgetItem(root, ["📚 Data Directories"])
        
        if self.pe_info.imports:
            import_item = QTreeWidgetItem(dir_item, [f"📦 Imports ({len(self.pe_info.imports)})"])
            import_item.setData(0, Qt.UserRole, "imports")
        
        if self.pe_info.exports:
            export_item = QTreeWidgetItem(dir_item, [f"📤 Exports ({len(self.pe_info.exports)})"])
            export_item.setData(0, Qt.UserRole, "exports")
    
    def on_tree_item_clicked(self, item, column):
        """Xử lý click tree item"""
        data_type = item.data(0, Qt.UserRole)
        
        if data_type == "dos_header":
            self.load_dos_header()
        elif data_type == "coff_header":
            self.load_coff_header()
        elif data_type == "optional_header":
            self.load_optional_header()
        elif data_type == "imports":
            self.tab_widget.setCurrentIndex(2)
            self.load_imports()
        elif data_type == "exports":
            self.tab_widget.setCurrentIndex(3)
            self.load_exports()
        elif data_type and data_type.startswith("section_"):
            section_name = data_type.replace("section_", "")
            self.load_section(section_name)
    
    def load_dos_header(self):
        """Hiển thị DOS Header"""
        self.table_details.setRowCount(0)
        self.tab_widget.setCurrentIndex(0)
        
        dos = self.pe_info.dos_header
        
        # Chỉ hiển thị các field quan trọng
        data = {
            "e_magic": f"{dos.magic_string} (0x{dos.e_magic:04X})",
            "e_cblp": f"0x{dos.e_cblp:04X}" if dos.e_cblp else "0x0000",
            "e_cp": f"0x{dos.e_cp:04X}" if dos.e_cp else "0x0000",
            "e_crlc": f"0x{dos.e_crlc:04X}" if dos.e_crlc else "0x0000",
            "e_cparhdr": f"0x{dos.e_cparhdr:04X}" if dos.e_cparhdr else "0x0000",
            "e_minalloc": f"0x{dos.e_minalloc:04X}" if dos.e_minalloc else "0x0000",
            "e_maxalloc": f"0x{dos.e_maxalloc:04X}" if dos.e_maxalloc else "0x0000",
            "e_ss": f"0x{dos.e_ss:04X}" if dos.e_ss else "0x0000",
            "e_sp": f"0x{dos.e_sp:04X}" if dos.e_sp else "0x0000",
            "e_csum": f"0x{dos.e_csum:04X}" if dos.e_csum else "0x0000",
            "e_ip": f"0x{dos.e_ip:04X}" if dos.e_ip else "0x0000",
            "e_cs": f"0x{dos.e_cs:04X}" if dos.e_cs else "0x0000",
            "e_lfarlc": f"0x{dos.e_lfarlc:04X}" if dos.e_lfarlc else "0x0000",
            "e_ovno": f"0x{dos.e_ovno:04X}" if dos.e_ovno else "0x0000",
            "e_oemid": f"0x{dos.e_oemid:04X}" if dos.e_oemid else "0x0000",
            "e_oeminfo": f"0x{dos.e_oeminfo:04X}" if dos.e_oeminfo else "0x0000",
            "e_lfanew (PE Offset)": f"0x{dos.e_lfanew:08X}",
            "Is Valid": "✅ Yes" if dos.is_valid else "❌ No"
        }
        
        for field, value in data.items():
            self._add_table_row(field, value)
        
        # Load hex của DOS header (64 bytes)
        try:
            dos_data = self.parser.read_bytes(0, 64)
            if dos_data:
                self.hex_viewer.load_data(dos_data, 0)
        except:
            pass
    
    def load_coff_header(self):
        """Hiển thị COFF Header"""
        self.table_details.setRowCount(0)
        self.tab_widget.setCurrentIndex(0)
        
        coff = self.pe_info.coff_header
        
        data = {
            "Machine": coff.machine_name,
            "Machine Value": f"0x{coff.machine:04X}",
            "Number of Sections": str(coff.number_of_sections),
            "Timestamp": DataFormatter.format_timestamp(coff.time_date_stamp),
            "Timestamp (Raw)": f"0x{coff.time_date_stamp:08X}",
            "Size of Optional Header": f"{coff.size_of_optional_header} bytes",
            "Characteristics": ", ".join(coff.characteristics_list),
            "Is EXE": "✅ Yes" if coff.is_exe else "❌ No",
            "Is DLL": "✅ Yes" if coff.is_dll else "❌ No"
        }
        
        for field, value in data.items():
            self._add_table_row(field, value)
    
    def load_optional_header(self):
        """Hiển thị Optional Header"""
        self.table_details.setRowCount(0)
        self.tab_widget.setCurrentIndex(0)
        
        opt = self.pe_info.optional_header
        
        data = {
            "Magic": opt.magic_string,
            "Linker Version": f"{opt.major_linker_version}.{opt.minor_linker_version}",
            "Size of Code": DataFormatter.format_size(opt.size_of_code),
            "Size of Initialized Data": DataFormatter.format_size(opt.size_of_initialized_data),
            "Size of Uninitialized Data": DataFormatter.format_size(opt.size_of_uninitialized_data),
            "Entry Point": f"0x{opt.address_of_entry_point:08X}",
            "Base of Code": f"0x{opt.base_of_code:08X}",
            "Image Base": f"0x{opt.image_base:016X}",
            "Section Alignment": f"0x{opt.section_alignment:08X}",
            "File Alignment": f"0x{opt.file_alignment:08X}",
            "Size of Image": DataFormatter.format_size(opt.size_of_image),
            "Size of Headers": DataFormatter.format_size(opt.size_of_headers),
            "Checksum": f"0x{opt.checksum:08X}",
            "Subsystem": opt.subsystem_name,
            "DLL Characteristics": "\n".join(opt.dll_characteristics_list) if opt.dll_characteristics_list else "None"
        }
        
        for field, value in data.items():
            self._add_table_row(field, value)
    
    def load_section(self, name: str):
        """Hiển thị thông tin Section"""
        self.table_details.setRowCount(0)
        self.tab_widget.setCurrentIndex(0)
        
        # Tìm section
        section = None
        for sec in self.pe_info.sections:
            if sec.name == name:
                section = sec
                break
        
        if not section:
            return
        
        data = {
            "Name": section.name,
            "Virtual Address": f"0x{section.virtual_address:08X}",
            "Virtual Size": DataFormatter.format_size(section.virtual_size),
            "Raw Data Size": DataFormatter.format_size(section.size_of_raw_data),
            "Raw Data Pointer": f"0x{section.pointer_to_raw_data:08X}",
            "Permissions": section.permissions,
            "Is Executable": "✅ Yes" if section.is_executable else "❌ No",
            "Is Writable": "✅ Yes" if section.is_writable else "❌ No",
            "Is Readable": "✅ Yes" if section.is_readable else "❌ No",
            "Entropy": DataFormatter.format_entropy(section.entropy),
            "Characteristics": "\n".join(section.characteristics_list[:10])
        }
        
        for field, value in data.items():
            row = self.table_details.rowCount()
            self.table_details.insertRow(row)
            self.table_details.setItem(row, 0, QTableWidgetItem(field))
            
            value_item = QTableWidgetItem(value)
            
            # Highlight entropy
            if "Entropy" in field and section.entropy >= 7.0:
                value_item.setForeground(QColor("#ff5555"))
            
            self.table_details.setItem(row, 1, value_item)
        
        # Load hex của section
        section_data = self.parser.read_bytes(section.pointer_to_raw_data, min(512, section.size_of_raw_data))
        if section_data:
            self.hex_viewer.load_data(section_data, section.pointer_to_raw_data)
    
    def load_imports(self):
        """Hiển thị Import Table"""
        self.table_imports.setRowCount(0)
        
        for imp in self.pe_info.imports:
            row = self.table_imports.rowCount()
            self.table_imports.insertRow(row)
            
            dll_item = QTableWidgetItem(imp.dll_name)
            count_item = QTableWidgetItem(str(imp.function_count))
            
            # Store functions in user data
            dll_item.setData(Qt.UserRole, imp.functions)
            
            self.table_imports.setItem(row, 0, dll_item)
            self.table_imports.setItem(row, 1, count_item)
    
    def on_import_clicked(self, item):
        """Show import functions in details tab"""
        row = item.row()
        dll_item = self.table_imports.item(row, 0)
        functions = dll_item.data(Qt.UserRole)
        
        if functions:
            # Show in details tab
            self.table_details.setRowCount(0)
            self.tab_widget.setCurrentIndex(0)
            
            dll_name = dll_item.text()
            self._add_table_row("DLL Name", dll_name)
            self._add_table_row("Function Count", str(len(functions)))
            self._add_table_row("", "")
            
            for i, func in enumerate(functions, 1):
                self._add_table_row(f"Function {i}", func)
    
    def load_exports(self):
        """Hiển thị Export Table"""
        if not self.pe_info.exports:
            self.list_exports.setText("No exports found")
            return
        
        lines = []
        lines.append(f"Total Exports: {len(self.pe_info.exports)}\n")
        lines.append("-" * 60)
        
        for exp in self.pe_info.exports:
            lines.append(f"Ordinal: {exp.ordinal:4d} | Address: 0x{exp.address:08X} | {exp.name}")
        
        self.list_exports.setText("\n".join(lines))
    
    def _add_table_row(self, field: str, value: str):
        """Helper: Thêm row vào table với formatting"""
        row = self.table_details.rowCount()
        self.table_details.insertRow(row)
        
        field_item = QTableWidgetItem(field)
        value_item = QTableWidgetItem(value)
        
        # Style cho header rows (bắt đầu bằng ===)
        if field.startswith("==="):
            field_item.setForeground(QColor("#4a9eff"))
            font = QFont()
            font.setBold(True)
            field_item.setFont(font)
            value_item.setFont(font)
        
        # Style cho empty separator rows
        elif field == "" and value == "":
            field_item.setBackground(QColor("#1e1e1e"))
            value_item.setBackground(QColor("#1e1e1e"))
        
        self.table_details.setItem(row, 0, field_item)
        self.table_details.setItem(row, 1, value_item)
    
    def export_report(self):
        """Export báo cáo"""
        if not self.pe_info:
            return
        
        file_path, file_type = QFileDialog.getSaveFileName(
            self, "Export Report", "", 
            "JSON Files (*.json);;Text Files (*.txt)"
        )
        
        if not file_path:
            return
        
        try:
            if file_type == "JSON Files (*.json)":
                success = JSONExporter.export_to_json(self.pe_info, file_path)
            else:
                success = TextExporter.export_to_text(self.pe_info, file_path)
            
            if success:
                QMessageBox.information(self, "Success", f"Report exported to:\n{file_path}")
                if self.logger:
                    self.logger.info(f"Exported report to {file_path}")
            else:
                QMessageBox.warning(self, "Error", "Failed to export report")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Export failed:\n{str(e)}")
            if self.logger:
                self.logger.error(f"Export failed: {e}")
    
    def clear_all(self):
        """Xóa toàn bộ"""
        self.tree_structure.clear()
        self.table_details.setRowCount(0)
        self.table_imports.setRowCount(0)
        self.hex_viewer.clear()
        self.list_exports.clear()
        self.lbl_file.setText("No file loaded")
        self.btn_export.setEnabled(False)
        self.current_file = ""
        
        if self.parser:
            self.parser.close()
            self.parser = None
        
        self.pe_info = None
        self.status_bar.showMessage("Cleared")
    
    def closeEvent(self, event):
        """Handle window close"""
        if self.parser:
            self.parser.close()
        event.accept()


def main():
    app = QApplication(sys.argv)
    app.setStyle('Fusion')
    
    window = PEAnalyzerGUI()
    window.show()
    
    sys.exit(app.exec_())


if __name__ == '__main__':
    main()