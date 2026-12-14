# ReconJP - Reconnaissance Toolkit for Penetration Testing

![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg) ![Python](https://img.shields.io/badge/Python-3.7+-blue.svg) ![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Mac-green.svg) ![Release](https://img.shields.io/github/v/release/ana464646/reconjp)

**Languages:** [日本語](README.md) | English

ReconJP is a comprehensive reconnaissance toolkit for penetration testing that runs on Windows and Mac. It combines network recon, web application recon, and OSINT collection.

## Usage example (help)

```bash
python cli.py --help
```

![usage](docs/usage.png)

## ⚠️ Disclaimer

Use only against targets you own or are explicitly authorized to test.

## Features

### Network recon
- Port scan (fast open/closed check of common ports)
- Service detection and OS detection
- Ping sweep (live-host discovery over a range)
- Auth testing (anonymous and wordlist login on SSH/FTP)

### Web application recon
- HTTP/HTTPS support check
- Directory and hidden-directory enumeration (e.g. `/admin`, `/secret`)
- File enumeration and technology-stack detection (CMS, framework, server)
- Form analysis, subdomain enumeration and subdomain vulnerability scan
- Basic vulnerability scan (information disclosure, directory traversal, with CVE refs)
- CMS-specific checks (WordPress, Drupal, Joomla) and web-server config-leak checks (Apache, Nginx)

### OSINT
- WHOIS lookup and other open-source information gathering

## Install

```bash
# Windows
install.bat

# Mac / Linux
./install.sh
```

## Usage

Run via the CLI (`cli.py` / `recon_tool.py`). See the Japanese README and `examples/` for module details and command examples.

## License

MIT — see the LICENSE file.
