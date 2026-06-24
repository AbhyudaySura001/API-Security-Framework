"""
Logging configuration for API Security Tester.
Color-coded output for different severity levels.
"""

import logging
import sys
from datetime import datetime

try:
    from colorama import Fore, Style, init
    init(autoreset=True)
    HAS_COLOR = True
except ImportError:
    HAS_COLOR = False


class ColorFormatter(logging.Formatter):
    """Custom formatter with color-coded severity levels."""

    if HAS_COLOR:
        COLORS = {
            logging.DEBUG: Fore.CYAN,
            logging.INFO: Fore.GREEN,
            logging.WARNING: Fore.YELLOW,
            logging.ERROR: Fore.RED,
            logging.CRITICAL: Fore.RED + Style.BRIGHT,
        }
    else:
        COLORS = {}

    ICONS = {
        logging.DEBUG: "[*]",
        logging.INFO: "[+]",
        logging.WARNING: "[!]",
        logging.ERROR: "[-]",
        logging.CRITICAL: "[X]",
    }

    def format(self, record):
        icon = self.ICONS.get(record.levelno, "[?]")
        color = self.COLORS.get(record.levelno, "")
        reset = Style.RESET_ALL if HAS_COLOR else ""
        timestamp = datetime.now().strftime("%H:%M:%S")

        msg = f"{color}{icon} [{timestamp}] {record.getMessage()}{reset}"
        return msg


def setup_logger(name="api_security_tester", level=logging.INFO, log_file=None):
    """Set up and return a configured logger."""
    logger = logging.getLogger(name)
    logger.setLevel(level)
    logger.handlers.clear()

    # Console handler with colors
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(ColorFormatter())
    logger.addHandler(console_handler)

    # File handler (plain text, no colors)
    if log_file:
        file_handler = logging.FileHandler(log_file)
        file_formatter = logging.Formatter(
            "%(asctime)s [%(levelname)s] %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S"
        )
        file_handler.setFormatter(file_formatter)
        logger.addHandler(file_handler)

    return logger


# Global logger instance
log = setup_logger()
