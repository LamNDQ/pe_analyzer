"""
Logger Configuration - Logging for PE Analyzer
"""

import logging
import os
from datetime import datetime


def setup_logger(name: str = "PE_Analyzer", 
                log_dir: str = "logs",
                log_level: int = logging.INFO) -> logging.Logger:
    """
    Setup logger với file và console output
    
    Args:
        name: Logger name
        log_dir: Directory cho log files
        log_level: Logging level
        
    Returns:
        Configured logger
    """
    # Tạo log directory nếu chưa có
    if not os.path.exists(log_dir):
        os.makedirs(log_dir)
    
    # Tạo logger
    logger = logging.getLogger(name)
    logger.setLevel(log_level)
    
    # Clear existing handlers
    if logger.hasHandlers():
        logger.handlers.clear()
    
    # Format
    formatter = logging.Formatter(
        '%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )
    
    # File handler (rotating daily)
    log_filename = os.path.join(
        log_dir,
        f"pe_analyzer_{datetime.now().strftime('%Y%m%d')}.log"
    )
    file_handler = logging.FileHandler(log_filename, encoding='utf-8')
    file_handler.setLevel(log_level)
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)
    
    # Console handler (chỉ WARNING và cao hơn)
    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.WARNING)
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)
    
    return logger


# Global logger instance
app_logger = setup_logger()