"""
PE Analyzer - Main Entry Point
"""

import sys
import os

# IMPORTANT: Add parent directory to path BEFORE any imports
current_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir = os.path.dirname(current_dir)
if parent_dir not in sys.path:
    sys.path.insert(0, parent_dir)

# Now import from src package
from PyQt5.QtWidgets import QApplication
from src.gui.main_window import PEAnalyzerGUI
from src.utils.logger import app_logger


def main():
    """Main function"""
    app_logger.info("Starting PE Analyzer...")
    
    # Create Qt Application
    app = QApplication(sys.argv)
    app.setStyle('Fusion')
    app.setApplicationName("PE Analyzer")
    app.setApplicationVersion("1.0")
    
    # Create and show main window
    window = PEAnalyzerGUI()
    window.show()
    
    app_logger.info("Application started successfully")
    
    # Run event loop
    exit_code = app.exec_()
    
    app_logger.info(f"Application closed with code {exit_code}")
    
    return exit_code


if __name__ == '__main__':
    sys.exit(main())