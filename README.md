[English](README.md) | [简体中文](README.zh-CN.md)

# F5 BIG-IP BYOL (Bring Your Own License)

A Python automation script for provisioning F5 Licenses (Bring Your Own License mode).

## Tested Environment

Tested with the following F5 BIG-IP version:

- BIG-IP `21.1.0.4-0.19.3`

## Prerequisites

- Python 3.8 or higher
- [uv](https://astral.sh) (recommended) or `pip`
- Install BIG-IP F5 VM and initiate it : change the root password and get the management IP address


## Installation & Usage

You can run this script using `uv` (recommended for automatic dependency management) or by manually installing the prerequisites into a virtual environment.

### Option 1: Using `uv` (Recommended)

`uv` will automatically resolve and install `paramiko` and `cryptography` in an isolated environment without manual setup.

1. **Run the script directly:**
   ```bash
   git clone https://github.com/kakashiops/f5-byol-automation
   cd f5-byol-automation
   uv run python f5_byol_automation.py <server_ip> <root_password>
   ```

---

### Option 2: Manual Installation (`pip`)

1. **Clone the repository:**
   ```bash
   git clone https://github.com/kakashiops/f5-byol-automation
   cd f5-byol-automation
   ```

2. **Create and activate a virtual environment:**
   ```bash
   python -m venv .venv
   
   # On Linux/macOS:
   source .venv/bin/activate
   
   # On Windows:
   .venv\Scripts\activate
   ```

3. **Install the required packages:**
   ```bash
   pip install paramiko cryptography
   ```
   *(Or just run `pip install -r requirements.txt`)*

4. **Run the script:**
   ```bash
   python f5_byol_automation.py <server_ip> <root_password>
   ```

## Generate public and private key similar to the F5

The public key shipped with BIG-IP has bytes 81 82 equal to bytes 83 84. I was lazy to write a proper patch to the jar files and asked AI to write a `weird.py` that generates a public and private with exactly the same characteric. Or use the pregenerated public and private keys of the repo.

## Configuration

```bash
python3 f5_byol_automation.py <server_ip> <root_password>
```
