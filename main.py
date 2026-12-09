#!/usr/bin/env python3
"""Run VulnScanner from a checkout: python main.py [targets] [options]"""
import sys

from scanner.cli import main

if __name__ == "__main__":
    sys.exit(main())
