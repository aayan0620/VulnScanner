# VulnScanner

## About

VulnScanner is a Python CLI tool that scans a host for open ports, fingerprints the services running on them using nmap, and flags known CVEs based on the detected version strings.

I built this to go a step further than a basic port scanner. Instead of just showing what's open, it tries to identify what software and version is actually running on each port, then checks that against known vulnerabilities. It's a good example of chaining a few different security techniques together into one workflow.

## Features

- Open port scanning on a target host
- Service and version fingerprinting via nmap
- CVE lookup based on detected versions
- Simple CLI interface

## Installation

Clone the repository:

```bash
git clone https://github.com/aayan0620/VulnScanner.git
cd VulnScanner
```

## Requirements

This tool relies on nmap being installed on your system. Make sure it's available before running the scanner.

## Usage

Run the scanner against a target host from the command line, specifying the host and any relevant options.
