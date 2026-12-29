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
   python f5_byol_automation.py
   ```

## Enable and Disable your desired features

The example-lic.txt contains a clean and tested BIG-IP F5 for LTM (didn't care to test GTM but should work).
For some reason the original maxxed BYOL licenses (now moved to all-example-lic-broken.txt) seem to have licenses that are conflicting and put the TMM process into blocking the VIPs with the RST error : "VIP disabled (administrative)".
But waiting for you for the **ultimate** pull request to build the Most Valuable BYOL License without any issues.

## Configuration

```bash
python3 f5_byol_automation.py <server_ip> <root_password>
```
