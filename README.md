<div align="center">

# PENTA


![Platform](https://img.shields.io/badge/Platform-Ubuntu%2022.04%2B-627C8C?style=flat-square)
![WSL2](https://img.shields.io/badge/WSL2-supported-627C8C?style=flat-square)
![Python](https://img.shields.io/badge/Python-3.10%2B-989398?style=flat-square)
![Tools](https://img.shields.io/badge/tools-nmap%20·%20nikto%20·%20ffuf%20·%20cloudfail-B9C7D2?style=flat-square)

**Automated web resource reconnaissance in a single pipeline:**
nmap · whois · nikto · ffuf · cloudfail · TLS · favicon · DNS · headers · sensitive files


</div>

---


<div align="center">

# Installation

</div>

## A. You're on Windows and don't have Ubuntu

### 1 - Enable WSL2

```powershell
wsl --install -d Ubuntu-22.04
```

### 2 - First Ubuntu launch

- **Username** - short, English, no spaces (e.g. `user`)
- **Password** - required for `sudo`

### 3 - Verify it's WSL2 (not WSL1)

```powershell
wsl -l -v
```

You should see `Ubuntu-22.04   Running   2`. The number **2** is required. If it shows **1** - convert it:
```powershell
wsl --set-version Ubuntu-22.04 2
```

### 4 - Open Ubuntu

Everything below happens inside the Ubuntu terminal, following the instructions below.

---

## You already have Ubuntu (or WSL2 with Ubuntu)

The full environment is set up with **a single script**. Works on Ubuntu 22.04 / 24.04 / 26.04, best on 22.04.

### 1 - Clone the repository

```bash
cd ~
git clone https://github.com/Svarovsqy/penta.git
cd penta
```

### 2 - Run the installer

```bash
chmod +x install.sh
./install.sh
```

The script will automatically install nmap, nikto, ffuf, SecLists, CloudFail, Python libraries, and configure sudo NOPASSWD for nmap.

### 3 - Run

```bash
python3 penta.py -u https://example.com
```

Done. The scan will start, and when finished you'll get a `FINAL_REPORT.html` on your desktop.

---

<div align="center">

# Usage

</div>

## Basic command

```bash
python3 penta.py -u https://example.com
```

## Flags

| Flag                 | What it does                                                |
|----------------------|-------------------------------------------------------------|
| `-u URL`             | Scan target (if omitted - will prompt interactively)        |
| `-o DIR`             | Output directory for the report (default: `~/Desktop`)      |
| `--ffuf-mode short`  | Force short ffuf mode (10 minutes per port)                 |
| `--ffuf-mode full`   | Force full ffuf mode (one hour per port, with progress bar) |
| `--ffuf-mode ask`    | Ask interactively (default)                                 
