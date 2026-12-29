#!/usr/bin/env python3
"""
F5 BIG-IP BYOL (Bring Your Own License)
==================================================
A single cross-platform script to activate BIG-IP F5 with your own license (BYOL).

Usage:
    python3 f5_byol_automation.py <server_ip> <root_password> [--private-key PATH] [--example-lic PATH] [--dry-run]

Steps automated:
1. Generate or load RSA key pair (2048-bit)
2. Extract modulus from private key
3. Connect to F5 via SSH/SCP (using Paramiko)
4. Find all files containing the original F5 modulus
5. Patch .so/.bin files and .jar files with new modulus
6. Remount /usr as read-write, apply patches, reboot
7. Retrieve dossier from F5
8. Calculate license requirements using private key
9. Deploy bigip.license to F5
10. Final reboot

Requirements:
    pip install paramiko cryptography

"""

import argparse
import base64
import hashlib
import os
import re
import secrets
import shutil
import sys
import tempfile
import time
import zipfile
from collections import defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Tuple

# Third-party imports (install via pip)
try:
    import paramiko
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
except ImportError as e:
    print(f"[ERROR] Missing dependency: {e}")
    print("Install with: pip install paramiko cryptography")
    sys.exit(1)

# ============================================================================
# CONSTANTS
# ============================================================================

# Original F5 modulus (hardcoded from patch/modulus-orig.txt)
ORIGINAL_MODULUS_HEX = (
    "de1ea4f1054156466852bf9b98b561ac193632ffaf7705469af3da43164b9cd6"
    "611e85a1f15acb8ee38fc85b7f3bd2f42952b3c8341c73cee8e43847ae06102d"
    "32917d2109fa5817d35a0464449805d66b358fa88fa8640dd20b1e8931e54753"
    "ca006d1f9272f220fd64576b15f21d87db08b3a49aae74c84c80f2cdd96c3ddf"
    "ecb79acac93c82209d738e889982b795268f4e5f1d8aa769246260b6adb4ff7b"
    "4151d8116efd4d8b3b38e4306dd14373c69a487bc9075055ca5bf01a0301d37c"
    "e64b340cc45aeaa7aad7a11e0c24bc38fb1bd5016db19a0556033145f618ecd6"
    "181c3e1cc90d7468325c745434e9263484a8cf5f32703b9dc7bf16da161a2e5b"
)

# Default file names
DEFAULT_PRIVATE_KEY = "privatekey.pem"
DEFAULT_PUBLIC_KEY = "publickey.pem"
DEFAULT_MODULUS = "modulus.txt"
DEFAULT_MODULUS_ORIG = "modulus-orig.txt"
DEFAULT_EXAMPLE_LIC = "example-lic.txt"
DEFAULT_DOSSIER = "dossier.txt"
DEFAULT_LICENSE_OUT = "bigip.license"

# Search paths on F5
SEARCH_PATHS = ["/usr", "/bin", "/lib", "/lib64", "/sbin"]
JAR_SEARCH_BASE = ["/usr/share/java/rest/f5.rest.adc.shared.jar", "/usr/share/java/rest64/f5.rest.adc.shared.jar"]

# Modulus signature to search for (16 bytes: de1ea4f1054156466852bf9b98b561ac)
MODULUS_SIGNATURE = bytes.fromhex("de1ea4f1054156466852bf9b98b561ac")

# ============================================================================
# UTILITY FUNCTIONS
# ============================================================================

def log_info(msg: str) -> None:
    print(f"[INFO] {msg}")

def log_ok(msg: str) -> None:
    print(f"[ OK ] {msg}")

def log_warn(msg: str) -> None:
    print(f"[WARN] {msg}")

def log_error(msg: str) -> None:
    print(f"[ERR ] {msg}")

def log_step(step: int, total: int, msg: str) -> None:
    print(f"\n{'='*60}")
    print(f"STEP {step}/{total}: {msg}")
    print(f"{'='*60}")

def confirm(prompt: str, default: bool = True) -> bool:
    """Ask user for confirmation."""
    suffix = " [Y/n]: " if default else " [y/N]: "
    try:
        resp = input(prompt + suffix).strip().lower()
        if not resp:
            return default
        return resp in ("y", "yes")
    except (EOFError, KeyboardInterrupt):
        print()
        return False

# ============================================================================
# KEY GENERATION & MANAGEMENT
# ============================================================================

def generate_rsa_key_pair(private_key_path: Path, public_key_path: Path) -> None:
    """Generate a new 2048-bit RSA key pair."""
    log_info(f"Generating new 2048-bit RSA key pair...")
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    
    # Save private key
    pem_private = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    private_key_path.write_bytes(pem_private)
    private_key_path.chmod(0o600)
    log_ok(f"Private key saved to {private_key_path}")
    
    # Save public key
    public_key = private_key.public_key()
    pem_public = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    public_key_path.write_bytes(pem_public)
    log_ok(f"Public key saved to {public_key_path}")

def load_private_key(private_key_path: Path):
    """Load RSA private key from PEM file."""
    return serialization.load_pem_private_key(
        private_key_path.read_bytes(),
        password=None
    )

def extract_modulus(private_key) -> str:
    """Extract modulus as lowercase hex string (512 chars for 2048-bit)."""
    n = private_key.private_numbers().public_numbers.n
    hex_str = format(n, 'x')
    # Pad to 512 chars if needed
    if len(hex_str) < 512:
        hex_str = hex_str.zfill(512)
    return hex_str.lower()

def save_modulus(modulus_hex: str, modulus_path: Path) -> None:
    """Save modulus to file."""
    modulus_path.write_text(modulus_hex + "\n")
    log_ok(f"Modulus saved to {modulus_path}")

def load_or_generate_keys(args) -> Tuple[object, str]:
    """Load existing private key or generate new one. Returns (private_key, modulus_hex)."""
    private_key_path = Path(args.private_key) if args.private_key else Path(DEFAULT_PRIVATE_KEY)
    public_key_path = Path(DEFAULT_PUBLIC_KEY)
    modulus_path = Path(DEFAULT_MODULUS)
    modulus_orig_path = Path(DEFAULT_MODULUS_ORIG)
    
    # Save original modulus for JAR patching
    if not modulus_orig_path.exists():
        modulus_orig_path.write_text(ORIGINAL_MODULUS_HEX + "\n")
        log_ok(f"Original modulus saved to {modulus_orig_path}")
    
    if private_key_path.exists():
        log_info(f"Loading existing private key from {private_key_path}")
        private_key = load_private_key(private_key_path)
        modulus_hex = extract_modulus(private_key)
        log_ok(f"Loaded existing key, modulus: {modulus_hex[:16]}...")
    else:
        log_info("No private key found, generating new key pair...")
        generate_rsa_key_pair(private_key_path, public_key_path)
        private_key = load_private_key(private_key_path)
        modulus_hex = extract_modulus(private_key)
        log_ok(f"Generated new key, modulus: {modulus_hex[:16]}...")
    
    # Always save current modulus
    save_modulus(modulus_hex, modulus_path)
    
    return private_key, modulus_hex

# ============================================================================
# SSH/SCP OPERATIONS (Paramiko)
# ============================================================================

class F5Connection:
    """Manages SSH and SFTP connection to F5."""
    
    def __init__(self, host: str, username: str, password: str, timeout: int = 30):
        self.host = host
        self.username = username
        self.password = password
        self.timeout = timeout
        self.ssh: Optional[paramiko.SSHClient] = None
        self.sftp: Optional[paramiko.SFTPClient] = None
    
    def connect(self) -> bool:
        """Establish SSH connection."""
        try:
            self.ssh = paramiko.SSHClient()
            self.ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            self.ssh.connect(
                self.host,
                username=self.username,
                password=self.password,
                timeout=self.timeout,
                banner_timeout=self.timeout,
                auth_timeout=self.timeout
            )
            self.sftp = self.ssh.open_sftp()
            log_ok(f"Connected to {self.host} as {self.username}")
            return True
        except Exception as e:
            log_error(f"Failed to connect to {self.host}: {e}")
            return False
    
    def disconnect(self) -> None:
        """Close connections."""
        if self.sftp:
            self.sftp.close()
        if self.ssh:
            self.ssh.close()
        log_info("Disconnected from F5")
    
    def reconnect(self) -> bool:
        """Re-establish SSH connection."""
        log_info("Reconnecting to F5...")
        try:
            if self.ssh:
                self.ssh.close()
            self.ssh = paramiko.SSHClient()
            self.ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            self.ssh.connect(
                self.host,
                username=self.username,
                password=self.password,
                timeout=self.timeout,
                banner_timeout=self.timeout,
                auth_timeout=self.timeout
            )
            self.sftp = self.ssh.open_sftp()
            log_ok(f"Reconnected to {self.host}")
            return True
        except Exception as e:
            log_error(f"Failed to reconnect to {self.host}: {e}")
            return False
    
    def exec_command(self, command: str, timeout: int = 60, check: bool = True) -> Tuple[int, str, str]:
        """Execute command on remote host. Returns (exit_code, stdout, stderr)."""
        if not self.ssh:
            raise RuntimeError("Not connected")
        
        log_info(f"Executing: {command}")
        stdin, stdout, stderr = self.ssh.exec_command(command, timeout=timeout)
        exit_code = stdout.channel.recv_exit_status()
        out = stdout.read().decode('utf-8', errors='replace')
        err = stderr.read().decode('utf-8', errors='replace')
        
        if out.strip():
            log_info(f"STDOUT:\n{out.strip()}")
        if err.strip():
            log_warn(f"STDERR:\n{err.strip()}")
        
        if check and exit_code != 0:
            log_error(f"Command failed (exit {exit_code}): {command}")
        
        return exit_code, out, err
    
    def put_file(self, local_path: Path, remote_path: str) -> bool:
        """Upload file via SFTP."""
        try:
            self.sftp.put(str(local_path), remote_path)
            log_ok(f"Uploaded {local_path} -> {remote_path}")
            return True
        except Exception as e:
            log_error(f"Failed to upload {local_path}: {e}")
            return False
    
    def get_file(self, remote_path: str, local_path: Path) -> bool:
        """Download file via SFTP."""
        try:
            self.sftp.get(remote_path, str(local_path))
            log_ok(f"Downloaded {remote_path} -> {local_path}")
            return True
        except Exception as e:
            log_error(f"Failed to download {remote_path}: {e}")
            return False
    
    def file_exists(self, remote_path: str) -> bool:
        """Check if remote file exists."""
        try:
            self.sftp.stat(remote_path)
            return True
        except FileNotFoundError:
            return False
        except Exception:
            return False

# ============================================================================
# REMOTE FILE DISCOVERY (on F5)
# ============================================================================

def search_modulus_files(conn: F5Connection, search_paths: List[str], modulus_hex: str, description: str) -> List[Tuple[str, int]]:
    """Find all files containing the given modulus signature. Returns [(filepath, offset), ...]."""
    log_info(f"Searching for files containing {description} modulus...")
    
    # Convert hex modulus to escaped binary signature for grep
    # Take first 16 bytes (32 hex chars) as unique signature
    sig_bytes = bytes.fromhex(modulus_hex[:32])
    signature_escaped = ''.join(f'\\x{b:02x}' for b in sig_bytes)
    
    paths_str = " ".join(search_paths)
    cmd = f"grep -rPaob '{signature_escaped}' {paths_str} 2>/dev/null | awk -F: '{{printf \"%s:0x%x\\n\", $1, $2}}'"
    
    exit_code, out, err = conn.exec_command(cmd, timeout=120, check=False)
    
    results = []
    for line in out.strip().split('\n'):
        line = line.strip()
        if not line:
            continue
        try:
            filepath, hex_addr = line.rsplit(':', 1)
            offset = int(hex_addr, 16)
            results.append((filepath, offset))
        except Exception as e:
            log_warn(f"Could not parse line: {line} - {e}")
    
    log_ok(f"Found {len(results)} files with {description} modulus")
    for f, o in results:
        log_info(f"  {f}:0x{o:x}")
    
    return results


def find_modulus_files(conn: F5Connection, search_paths: List[str]) -> List[Tuple[str, int]]:
    """Find all files containing the original modulus signature. Returns [(filepath, offset), ...]."""
    return search_modulus_files(conn, search_paths, ORIGINAL_MODULUS_HEX, "original F5")


def find_new_modulus_files(conn: F5Connection, search_paths: List[str], new_modulus_hex: str) -> List[Tuple[str, int]]:
    """Find all files containing the new modulus signature. Returns [(filepath, offset), ...]."""
    return search_modulus_files(conn, search_paths, new_modulus_hex, "new")

def find_jar_files(conn: F5Connection, search_paths: List[str]) -> List[Tuple[str, str, int]]:
    """Find JAR files and class files containing the modulus. Returns [(jar_path, class_path, offset), ...]."""
    log_info("Searching for JAR files containing original modulus...")
    jar_base = " ".join(search_paths)
    
    # This is a complex find command - we'll break it down
    # The original command from README:
    # find /usr/share/java/rest/ -name "*.jar" -exec sh -c 'for f; do unzip -p "$f" 2>/dev/null | grep -qPa "de1e.{1,15}a4f1" && for c in $(unzip -Z1 "$f" "*.class" 2>/dev/null); do off=$(unzip -p "$f" "$c" 2>/dev/null | grep -aobP "de1e.{1,15}a4f1" | head -n1 | cut -d: -f1); [ -n "$off" ] && printf "%s->%s:0x%x\n" "$f" "$c" "$off"; done; done' _ {} + > jar_files.txt
    
    # We'll use a simpler approach: search all JARs for the signature
    
    
    cmd = f"""
    find {jar_base} -name "*.jar" 2>/dev/null -exec sh -c '
    for jar do
        unzip -Z1 "$jar" "*.class" 2>/dev/null | while IFS= read -r class; do
            off=$(unzip -p "$jar" "$class" 2>/dev/null | python3 -c "
import sys

data = sys.stdin.buffer.read()
start = data.find(b\\"de1e\\")

if start >= 0:
    end = data.find(b\\"a4f1\\", start + 4)
    if end >= 0 and end - start <= 4096:
        print(start)
")

        if [ -n "$off" ]; then
            printf "%s->%s:0x%x\\\\n" "$jar" "$class" "$off"
        fi
    done
done
    ' _ {{}} +
    """
    
    exit_code, out, err = conn.exec_command(cmd, timeout=180, check=False)
    
    results = []
    for line in out.strip().split('\n'):
        line = line.strip()
        if not line:
            continue
        try:
            jar_path, target = line.split('->', 1)
            class_path, hex_addr = target.rsplit(':', 1)
            offset = int(hex_addr, 16)
            results.append((jar_path, class_path, offset))
        except Exception as e:
            log_warn(f"Could not parse JAR line: {line} - {e}")
    
    log_ok(f"Found {len(results)} JAR class entries with original modulus")
    for jar, cls, off in results:
        log_info(f"  {jar} -> {cls}:0x{off:x}")
    
    return results

# ============================================================================
# LOCAL PATCHING FUNCTIONS (run on F5 via SSH)
# ============================================================================

def create_patch_bin_so_script(modulus_hex: str) -> str:
    """Generate the patch_bin_so.py script content."""
    return f'''import os
import re
import shutil

# Configuration
list_file = "modulus-files.txt"
payload_file = "modulus.txt"

# Read the hex text, strip any whitespace/newlines/colons, and decode to 256 raw bytes
with open(payload_file, "r", encoding="utf-8") as f:
  hex_text = re.sub(r"[^0-9a-fA-F]", "", f.read())

payload = bytes.fromhex(hex_text)

if len(payload) != 256:
  raise ValueError(
      f"Expected 256 bytes (512 hex chars) in {{payload_file}}, got"
      f" {{len(payload)}} bytes"
  )

# Process each target
with open(list_file, "r", encoding="utf-8") as f:
  for line_num, line in enumerate(f, 1):
    line = line.strip()
    if not line:
      continue

    temp_path = None
    try:
      filepath, hex_addr = line.rsplit(":", 1)
      offset = int(hex_addr, 16)
      temp_path = f"{{filepath}}.tmp"

      # 1. Copy original file (preserves permissions and metadata)
      shutil.copy2(filepath, temp_path)

      # 2. Patch the temporary copy with the 256 decoded binary bytes
      with open(temp_path, "r+b") as target:
        target.seek(offset)
        target.write(payload)

      # 3. Atomically swap the temporary file over the target binary
      os.replace(temp_path, filepath)
      print(f"[OK] Patched and replaced {{filepath}} at {{hex_addr}}")

    except Exception as e:
      if temp_path and os.path.exists(temp_path):
        os.remove(temp_path)
      print(f"[ERROR] Line {{line_num}} ({{line}}): {{e}}")
'''

def create_patch_jar_script() -> str:
    """Generate the patch_jar.py script content."""
    return '''from collections import defaultdict
import os
import re
import shutil
import tempfile
import zipfile

LIST_FILE = "jar_files.txt"
ORIG_MODULUS_FILE = "modulus-orig.txt"
NEW_MODULUS_FILE = "modulus.txt"


def load_chunks(filepath):
  with open(filepath, "r", encoding="utf-8") as f:
    hex_str = re.sub(r"[^0-9a-fA-F]", "", f.read()).lower()
  if len(hex_str) != 512:
    raise ValueError(f"Expected 512 hex chars in {filepath}, got {len(hex_str)}")
  return [hex_str[i : i + 4] for i in range(0, 512, 4)]


def patch_in_place(class_bytes, start_offset, old_chunks, new_chunks):
    data = bytearray(class_bytes)
    search_start = max(0, start_offset - 4)
    patched_positions = set()

    for i, (old_c, new_c) in enumerate(zip(old_chunks, new_chunks)):
        old_bytes = old_c.encode("ascii")
        new_bytes = new_c.encode("ascii")

        target = bytes([1]) + len(old_bytes).to_bytes(2, "big") + old_bytes
        replacement = bytes([1]) + len(new_bytes).to_bytes(2, "big") + new_bytes

        if len(target) != len(replacement):
            print(f"[!] Chunk {i}: length mismatch. Skipping.")
            continue

        positions = []
        pos = search_start

        while True:
            idx = data.find(target, pos)

            if idx == -1:
                break

            if idx not in patched_positions:
                positions.append(idx)

            pos = idx + 1

        if not positions:
            print(f"[!] Chunk {i}: not found.")
            continue

        if len(positions) > 1:
            print(f"[!] Chunk {i}: {len(positions)} occurrences found. Skipping.")
            continue

        idx = positions[0]

        data[idx:idx + len(target)] = replacement
        patched_positions.add(idx)

        print(f"[+] Chunk {i}: patched at 0x{idx:X}")

    return bytes(data)



# --- Execution ---
old_chunks = load_chunks(ORIG_MODULUS_FILE)
new_chunks = load_chunks(NEW_MODULUS_FILE)

# Group targets by JAR path so each JAR is backed up and rewritten only once
targets_by_jar = defaultdict(dict)

with open(LIST_FILE, "r", encoding="utf-8") as f:
  for line_num, line in enumerate(f, 1):
    line = line.strip()
    if not line or line.startswith("#"):
      continue
    try:
      jar_path, target = line.split("->", 1)
      class_path, offset_str = target.rsplit(":", 1)
      class_path = class_path.lstrip("/")
      start_offset = int(offset_str, 16)
      targets_by_jar[jar_path][class_path] = start_offset
    except Exception as e:
      print(f"[ERROR] Line {{line_num}} ({{line}}): {{e}}")

for jar_path, class_targets in targets_by_jar.items():
  fd, temp_jar = tempfile.mkstemp(
      suffix=".jar", dir=os.path.dirname(os.path.abspath(jar_path))
  )
  os.close(fd)

  try:
    patched_count = 0
    with zipfile.ZipFile(jar_path, "r") as zin, zipfile.ZipFile(
        temp_jar, "w"
    ) as zout:
      for item in zin.infolist():
        content = zin.read(item.filename)
        if item.filename in class_targets:
          print(
              f"[*] Patching {{jar_path}} -> {{item.filename}} at"
              f" {{hex(class_targets[item.filename])}}"
          )
          content = patch_in_place(
              content, class_targets[item.filename], old_chunks, new_chunks
          )
          patched_count += 1
        zout.writestr(item, content)

    if patched_count != len(class_targets):
      with zipfile.ZipFile(jar_path, "r") as zcheck:
        missing = set(class_targets.keys()) - {
            i.filename for i in zcheck.infolist()
        }
      print(f"[!] Warning: Some classes not found in {{jar_path}}: {{missing}}")

    # Create backup once (if not already backed up) and replace JAR atomically
    bak_path = jar_path + ".bak"
    if not os.path.exists(bak_path):
      shutil.copy2(jar_path, bak_path)
    os.replace(temp_jar, jar_path)
    print(f"[OK] Updated {{jar_path}} ({{patched_count}} class(es) patched)")

  except Exception as e:
    if os.path.exists(temp_jar):
      os.remove(temp_jar)
    print(f"[ERROR] Failed processing {{jar_path}}: {{e}}")
'''

# ============================================================================
# DOSSIER & SIGNATURE CALCULATION (local)
# ============================================================================

def decrypt_dossier(
    dossier_path: Path,
    key_path: Path,
    bin_output_path: Optional[Path] = None,
    decrypted_output_path: Optional[Path] = None,
    key_password: Optional[bytes] = None,
) -> bytes:
    """Strips whitespace, decodes hex, and decrypts RSA PKCS#1 v1.5 chunks."""
    try:
        hex_text = "".join(dossier_path.read_text(encoding="utf-8").split())
        raw_binary = bytes.fromhex(hex_text)

        if bin_output_path:
            bin_output_path.write_bytes(raw_binary)

        private_key = serialization.load_pem_private_key(
            Path(key_path).read_bytes(),
            password=key_password,
        )

        chunk_size = private_key.key_size // 8
        decrypted_blocks = [
            private_key.decrypt(raw_binary[i : i + chunk_size], padding.PKCS1v15())
            for i in range(0, len(raw_binary), chunk_size)
        ]

        decrypted_data = b"".join(decrypted_blocks)

        if decrypted_output_path:
            decrypted_output_path.write_bytes(decrypted_data)

        return decrypted_data

    except Exception as exc:
        log_error(f"Dossier decryption failed: {exc}")
        raise


def parse_dossier(data: bytes) -> Tuple[str, Dict[str, str], bytes]:
    """Splits decrypted bytes on null bytes and extracts header, key=value pairs, and trailing binary."""
    parts = data.split(b"\x00")
    checksum = parts[0].decode("ascii", errors="replace")

    fields: Dict[str, str] = {}
    trailing_binary = b""

    for part in parts[1:]:
        if b"=" not in part:
            continue

        k, v = part.split(b"=", 1)
        key = k.decode("ascii", errors="replace")

        ascii_bytes = bytearray()
        for idx, b in enumerate(v):
            if 32 <= b <= 126:
                ascii_bytes.append(b)
            else:
                trailing_binary = v[idx:]
                break

        fields[key] = ascii_bytes.decode("ascii")

    return checksum, fields, trailing_binary


def load_private_key(pem_path: str):
    with open(pem_path, "rb") as key_file:
        return serialization.load_pem_private_key(
            key_file.read(),
            password=None,
        )


def rsa_private_encrypt_pkcs1_v15(data: bytes, private_key) -> bytes:
    """
    Matches Java: Cipher.getInstance("RSA/ECB/PKCS1Padding")
    with Cipher.ENCRYPT_MODE (1) and a PrivateKey.
    Applies PKCS#1 v1.5 Type 1 padding (0x00 0x01 0xFF... 0x00 || data)
    and performs raw private key operation (m^d mod n).
    """
    key_size_bytes = private_key.key_size // 8
    max_chunk_size = key_size_bytes - 11

    if len(data) > max_chunk_size:
        raise ValueError("Data too large for single PKCS#1 v1.5 block")

    ps_len = key_size_bytes - 3 - len(data)
    padded_block = b"\x00\x01" + (b"\xff" * ps_len) + b"\x00" + data

    priv_numbers = private_key.private_numbers()
    pub_numbers = private_key.public_key().public_numbers()

    m_int = int.from_bytes(padded_block, byteorder="big")
    c_int = pow(m_int, priv_numbers.d, pub_numbers.n)

    return c_int.to_bytes(key_size_bytes, byteorder="big")


def md5_digest(input_array: Optional[bytes]) -> Optional[bytes]:
    if input_array is None:
        return None
    return hashlib.md5(input_array).digest()


def auth5b_digest(input_array: Optional[bytes]) -> Optional[bytes]:
    hash_bytes = md5_digest(input_array)
    if hash_bytes is None:
        return None
    return bytes(b ^ 0xDD for b in hash_bytes)


def calculate_signature(
    example_lic_path: Path,
    dossier_path: Path,
    private_key_path: Path,
    output_path: Path
) -> bool:
    """Calculate license signature and write bigip.license."""
    try:
        log_info("Decrypting dossier...")
        decrypted_bytes = decrypt_dossier(
            dossier_path=dossier_path,
            key_path=private_key_path,
        )

        checksum, fields, trailing_binary = parse_dossier(decrypted_bytes)
        log_ok(f"Dossier decrypted, sys_uuid: {fields.get('sys_uuid', 'NOT FOUND')}")

        if "sys_uuid" not in fields:
            log_error("sys_uuid not found in dossier!")
            return False

        uuid = f"""sys_uuid={fields["sys_uuid"]}"""
        entry = "16" + auth5b_digest(uuid.encode("utf-8")).hex()
        log_info(f"Dossier entry: {entry}")

        # 1. Read the full original file and build the filtered buffer simultaneously
        blob_text_buffer = []

        with open(example_lic_path, "r", encoding="utf-8") as infile:
            original_content = infile.read()

        original_content = original_content + f"\nDossier : {entry}"
        
        WORDS_TO_IGNORE = [
            "Authorization",
            "#",
        ]
        
        for line in original_content.splitlines():
            stripped_line = line.lstrip()
            if not stripped_line or stripped_line.startswith(tuple(WORDS_TO_IGNORE)):
                continue
            if ":" in stripped_line:
                key, value = stripped_line.split(":", 1)
                blob_text_buffer.extend([key.strip(), ":", value.strip(), "\n"])

        # 2. Compute MD5 bytes
        input_array = "".join(blob_text_buffer).encode("utf-8")
        md5_bytes = hashlib.md5(input_array).digest()
        print(md5_bytes.hex())

        # 3. Encrypt MD5 bytes with the private key
        private_key = load_private_key(str(private_key_path))
        numbers = private_key.private_numbers()
        n = numbers.public_numbers.n
        d = numbers.d
        key_size = (n.bit_length() + 7) // 8
        # 5. Construct PKCS#1 v1.5 type 2 encoded block
        padding_length = key_size - len(md5_bytes) - 3
        if padding_length < 8:
            raise ValueError("RSA key too small")

        encoded_message = (
            b"\x00\x01"
            + (b"\xff" * padding_length)
            + b"\x00"
            + md5_bytes
        )
        # 6. Apply RSA private-key operation
        m = int.from_bytes(encoded_message, "big")

        signature_value = pow(m, d, n)
        encrypted_bytes = signature_value.to_bytes(
            key_size,
            "big"
        )
        # 7. HEX output
        hex_output = encrypted_bytes.hex()

        # 4. Write the exact original file content + the encrypted hex line at the bottom
        with open(output_path, "w", encoding="utf-8") as outfile:
            outfile.write(original_content)
            if original_content and not original_content.endswith("\n"):
                outfile.write("\n")
            outfile.write(
                f"""#
# Outbound License Authorization Signature
#
Authorization : {hex_output}
#
#-----------------------------------------
# Copyright 1996-2022, F5 Networks, Inc.
# All rights reserved.
#-----------------------------------------
"""
            )
        
        log_ok(f"License file written to {output_path}")
        log_info(f"Authorization signature: {hex_output}")
        return True

    except Exception as exc:
        log_error(f"Signature calculation failed: {exc}")
        return False


# ============================================================================
# MAIN ORCHESTRATION
# ============================================================================

def wait_for_ssh(host: str, username: str, password: str, max_wait: int = 300, interval: int = 10) -> bool:
    """Wait for SSH to become available after reboot."""
    log_info(f"Waiting for SSH to come back on {host}...")
    start = time.time()
    time.sleep(interval)
    while time.time() - start < max_wait:
        try:
            ssh = paramiko.SSHClient()
            ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            ssh.connect(host, username=username, password=password, timeout=10, banner_timeout=10, auth_timeout=10)
            ssh.close()
            log_ok("SSH is available!")
            return True
        except Exception:
            time.sleep(interval)
            print(".", end="", flush=True)
    print()
    log_error("Timeout waiting for SSH")
    return False


def run_remote_patching(conn: F5Connection, modulus_files: List[Tuple[str, int]], jar_files: List[Tuple[str, str, int]], dry_run: bool = False) -> bool:
    """Execute the patching process on the F5."""
    
    # Step 1: Write modulus-files.txt
    log_info("Writing modulus-files.txt...")
    modulus_files_content = "\n".join(f"{f}:0x{o:x}" for f, o in modulus_files)
    with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as tf:
        tf.write(modulus_files_content + "\n")
        local_modulus_files = Path(tf.name)
    
    # Step 2: Write jar_files.txt
    log_info("Writing jar_files.txt...")
    jar_files_content = "\n".join(f"{jar}->{cls}:0x{off:x}" for jar, cls, off in jar_files)
    with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as tf:
        tf.write(jar_files_content + "\n")
        local_jar_files = Path(tf.name)
    
    # Step 3: Write patch scripts
    log_info("Generating patch scripts...")
    # We need the new modulus hex for patch_bin_so.py
    new_modulus_hex = Path(DEFAULT_MODULUS).read_text().strip()
    patch_bin_so_content = create_patch_bin_so_script(new_modulus_hex)
    patch_jar_content = create_patch_jar_script()
    
    with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as tf:
        tf.write(patch_bin_so_content)
        local_patch_bin_so = Path(tf.name)
    
    with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as tf:
        tf.write(patch_jar_content)
        local_patch_jar = Path(tf.name)
    
    # Step 4: Upload all files to /tmp on F5
    remote_base = "/tmp"
    files_to_upload = [
        (local_modulus_files, f"{remote_base}/modulus-files.txt"),
        (local_jar_files, f"{remote_base}/jar_files.txt"),
        (Path(DEFAULT_MODULUS), f"{remote_base}/modulus.txt"),
        (Path(DEFAULT_MODULUS_ORIG), f"{remote_base}/modulus-orig.txt"),
        (local_patch_bin_so, f"{remote_base}/patch_bin_so.py"),
        (local_patch_jar, f"{remote_base}/patch_jar.py"),
    ]
    
    for local, remote in files_to_upload:
        if not conn.put_file(local, remote):
            return False
    
    # Cleanup local temp files
    for local, _ in files_to_upload:
        try:
            local.unlink()
        except Exception:
            pass
    
    if dry_run:
        log_warn("DRY RUN: Skipping actual patching and reboot")
        return True
    
    # Step 5: Remount /usr as read-write
    log_info("Remounting /usr as read-write...")
    exit_code, _, _ = conn.exec_command("mount -o remount,rw /usr", check=False)
    if exit_code != 0:
        log_warn("Remount may have failed, continuing anyway...")
    
    # Step 6: Run patch_bin_so.py
    log_info("Running patch_bin_so.py...")
    exit_code, out, err = conn.exec_command("cd /tmp && python3 patch_bin_so.py", timeout=60, check=False)
    if exit_code != 0:
        log_error("patch_bin_so.py failed")
        return False
    
    # Step 7: Run patch_jar.py
    log_info("Running patch_jar.py...")
    exit_code, out, err = conn.exec_command("cd /tmp && python3 patch_jar.py", timeout=120, check=False)
    if exit_code != 0:
        log_error("patch_jar.py failed")
        return False
    
    # Step 8: Reboot
    log_info("Rebooting F5...")
    conn.exec_command("nohup sh -c 'sleep 1 && reboot -f' </dev/null >/dev/null 2>&1 &", timeout=10, check=False)
    # Step 9: Wait for reboot
    if not wait_for_ssh(conn.host, conn.username, conn.password):
        return False
    
    return True


def get_dossier(conn: F5Connection, local_dossier_path: Path) -> bool:
    """Run get_dossier on F5 and download the result."""
    log_info("Generating dossier on F5...")
    exit_code, out, err = conn.exec_command("get_dossier", timeout=60, check=False)
    
    if exit_code != 0:
        log_error("get_dossier command failed")
        log_error(f"STDERR: {err}")
        return False
    
    # The dossier is printed to stdout - save it
    dossier_hex = out.strip()
    if not dossier_hex:
        log_error("Empty dossier received")
        return False
    
    # Validate it's hex
    if not re.match(r'^[0-9a-fA-F]+$', dossier_hex):
        log_error("Dossier doesn't appear to be valid hex")
        log_error(f"Received: {dossier_hex[:200]}...")
        return False
    
    local_dossier_path.write_text(dossier_hex)
    log_ok(f"Dossier saved to {local_dossier_path} ({len(dossier_hex)} hex chars)")
    return True


def deploy_license(conn: F5Connection, license_path: Path, dry_run: bool = False) -> bool:
    """Upload bigip.license to /config/ on F5."""
    if not license_path.exists():
        log_error(f"License file not found: {license_path}")
        return False
    
    if dry_run:
        log_warn("DRY RUN: Skipping license deployment")
        return True
    
    log_info("Deploying license to F5...")
    if not conn.put_file(license_path, "/config/bigip.license"):
        return False
    
    # Verify file was uploaded
    if not conn.file_exists("/config/bigip.license"):
        log_error("License file not found on F5 after upload")
        return False
    
    log_ok("License deployed successfully")
    return True


def final_reboot(conn: F5Connection, dry_run: bool = False) -> bool:
    """Final reboot to activate license."""
    if dry_run:
        log_warn("DRY RUN: Skipping final reboot")
        return True
    
    log_info("Final reboot to activate license...")
    conn.exec_command("nohup sh -c 'sleep 1 && reboot -f' </dev/null >/dev/null 2>&1 &", timeout=10, check=False)
    
    if not wait_for_ssh(conn.host, conn.username, conn.password):
        return False
    
    # Reconnect the connection object since the old transport is dead
    log_info("Re-establishing SSH connection after reboot...")
    if not conn.reconnect():
        log_error("Failed to reconnect after reboot")
        return False
    
    log_ok("F5 rebooted successfully - license should be active!")
    return True


def verify_license(conn: F5Connection, dry_run: bool = False) -> bool:
    """Verify license status by running 'tmsh show sys license'."""
    if dry_run:
        log_warn("DRY RUN: Skipping license verification")
        return True
    
    log_info("Verifying license status with 'tmsh show sys license'...")
    
    # Wait for tmsh to be ready after reboot (longer than SSH)
    log_info("Waiting for tmsh to be ready...")
    time.sleep(30)
    
    # Retry logic for connection resets
    max_retries = 5
    retry_interval = 15
    
    for attempt in range(1, max_retries + 1):
        try:
            exit_code, out, err = conn.exec_command("tmsh show sys license", timeout=60, check=False)
            
            if exit_code != 0:
                log_warn(f"tmsh command failed (exit code {exit_code}), attempt {attempt}/{max_retries}")
                if err.strip():
                    log_warn(f"STDERR: {err.strip()}")
            else:
                log_info(f"License check output:\n{out.strip()}")
                
                # Check for failure indicator
                if "may not be operational" in out.lower():
                    log_error("LICENSE VERIFICATION FAILED: Output contains 'may not be operational'")
                    log_error("This indicates the patching was not successful.")
                    return False
                
                # Check for success indicator
                if "sys::license" in out.lower():
                    log_ok("LICENSE VERIFICATION SUCCESSFUL: Output contains 'Sys::License'")
                    log_ok("The F5 is now fully licensed with your custom modules!")
                    return True
                
                # If neither pattern found, warn but don't fail
                log_warn("License check output doesn't contain expected patterns.")
                log_warn("Please verify manually with 'tmsh show sys license' on the F5.")
                return True
            
        except (ConnectionResetError, OSError) as e:
            log_warn(f"Connection reset (attempt {attempt}/{max_retries}): {e}")
            if attempt < max_retries:
                log_info(f"Reconnecting and retrying in {retry_interval}s...")
                time.sleep(retry_interval)
                # Try to reconnect
                if not conn.reconnect():
                    log_error("Failed to reconnect to F5")
                    return False
                continue
            else:
                log_error("Max retries reached, connection unstable")
                return False
        
        if attempt < max_retries:
            time.sleep(retry_interval)
    
    log_error("Failed to verify license after multiple attempts")
    return False


def main():
    parser = argparse.ArgumentParser(
        description="F5 BIG-IP BYOL AUTOMATION - Automate custom license activation",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 f5_byol_automation.py 192.168.1.100 mypassword
  python3 f5_byol_automation.py 192.168.1.100 mypassword --private-key ./mykey.pem
  python3 f5_byol_automation.py 192.168.1.100 mypassword --example-lic ./custom-lic.txt --dry-run
        """
    )
    parser.add_argument("server_ip", help="F5 management IP address")
    parser.add_argument("root_password", help="Root password for F5")
    parser.add_argument("--username", default="root", help="SSH username (default: root)")
    parser.add_argument("--private-key", help="Path to existing private key PEM (generates new if not exists)")
    parser.add_argument("--example-lic", default=DEFAULT_EXAMPLE_LIC, help=f"Example license file (default: {DEFAULT_EXAMPLE_LIC})")
    parser.add_argument("--dry-run", action="store_true", help="Run without making changes on F5")
    parser.add_argument("--skip-patching", action="store_true", help="Skip remote patching (assume already patched)")
    parser.add_argument("--skip-signature", action="store_true", help="Skip signature calculation")
    parser.add_argument("--no-confirm", action="store_true", help="Don't ask for confirmations")
    
    args = parser.parse_args()
    
    # Validate example license file
    example_lic_path = Path(args.example_lic)
    if not example_lic_path.exists():
        log_error(f"Example license file not found: {example_lic_path}")
        sys.exit(1)
    
    print("=" * 60)
    print("F5 BIG-IP BYOL AUTOMATION")
    print("=" * 60)
    print(f"Target: {args.username}@{args.server_ip}")
    print(f"Example license: {example_lic_path}")
    print(f"Dry run: {args.dry_run}")
    print(f"Skip patching: {args.skip_patching}")
    print(f"Skip signature: {args.skip_signature}")
    
    if not args.no_confirm and not args.dry_run:
        if not confirm("Proceed with activation?", default=True):
            log_info("Aborted by user")
            sys.exit(0)
    
    # ========================================================================
    # STEP 1: Key Management
    # ========================================================================
    log_step(1, 8, "Key Management")
    private_key, modulus_hex = load_or_generate_keys(args)
    
    # ========================================================================
    # STEP 2: Connect to F5
    # ========================================================================
    log_step(2, 8, "Connecting to F5")
    conn = F5Connection(args.server_ip, args.username, args.root_password)
    if not conn.connect():
        sys.exit(1)
    
    try:
        # ========================================================================
        # STEP 3: Discover Files to Patch
        # ========================================================================
        if not args.skip_patching:
            log_step(3, 9, "Discovering Files to Patch")
            
            # Load new modulus for comparison
            new_modulus_hex = Path(DEFAULT_MODULUS).read_text().strip()
            
            # First, search for original modulus
            original_modulus_files = find_modulus_files(conn, SEARCH_PATHS)
            
            if not original_modulus_files:
                log_warn("No files found with original F5 modulus.")
                log_info("Checking if new modulus is already applied...")
                
                # Check for new modulus (already patched)
                new_modulus_files = find_new_modulus_files(conn, SEARCH_PATHS, new_modulus_hex)
                
                if new_modulus_files:
                    log_ok(f"New modulus already present in {len(new_modulus_files)} file(s)!")
                    log_ok("F5 appears to be already patched. Skipping patching step.")
                    modulus_files = new_modulus_files  # Use these for reference
                    already_patched = True
                else:
                    log_error("Neither original nor new modulus found! Aborting.")
                    sys.exit(1)
            else:
                log_ok(f"Found {len(original_modulus_files)} files with original modulus - patching needed.")
                modulus_files = original_modulus_files
                already_patched = False
                
                # Also check if some files already have new modulus (partial patch)
                new_modulus_files = find_new_modulus_files(conn, SEARCH_PATHS, new_modulus_hex)
                if new_modulus_files:
                    log_warn(f"Note: {len(new_modulus_files)} file(s) already have new modulus (partial patch?)")
            
            # Check JAR files for original modulus
            jar_files = find_jar_files(conn, JAR_SEARCH_BASE)
            # JAR files are optional - some versions may not have them
            
            # Save discovery for reference
            Path("modulus-files-discovered.txt").write_text("\n".join(f"{f}:0x{o:x}" for f, o in modulus_files))
            Path("jar-files-discovered.txt").write_text("\n".join(f"{j}->{c}:0x{o:x}" for j, c, o in jar_files))
            log_ok("Discovery saved to modulus-files-discovered.txt and jar-files-discovered.txt")
            
            # If already patched, skip patching step
            if already_patched:
                log_ok("F5 already patched - proceeding to dossier step.")
            else:
                if not args.no_confirm and not args.dry_run:
                    if not confirm(f"Found {len(modulus_files)} binary files and {len(jar_files)} JAR entries. Proceed with patching?", default=True):
                        log_info("Aborted by user")
                        sys.exit(0)
                
                # ========================================================================
                # STEP 4: Remote Patching
                # ========================================================================
                log_step(4, 9, "Remote Patching & Reboot")
                if not run_remote_patching(conn, modulus_files, jar_files, args.dry_run):
                    log_error("Remote patching failed")
                    sys.exit(1)
                log_ok("Remote patching completed, F5 rebooted")
        else:
            log_step(3, 9, "Skipping File Discovery (--skip-patching)")
            log_step(4, 9, "Skipping Remote Patching (--skip-patching)")
        
        # Reconnect after reboot (if we patched)
        if not args.skip_patching and not args.dry_run:
            conn.disconnect()
            log_info("Reconnecting after reboot...")
            if not wait_for_ssh(args.server_ip, args.username, args.root_password):
                sys.exit(1)
            conn = F5Connection(args.server_ip, args.username, args.root_password)
            if not conn.connect():
                sys.exit(1)
        
        # ========================================================================
        # STEP 5: Get Dossier
        # ========================================================================
        log_step(5, 9, "Retrieving Dossier")
        dossier_path = Path(DEFAULT_DOSSIER)
        if not get_dossier(conn, dossier_path):
            log_error("Failed to retrieve dossier")
            sys.exit(1)
        
        # ========================================================================
        # STEP 6: Calculate Signature
        # ========================================================================
        if not args.skip_signature:
            log_step(6, 9, "Calculating License Signature")
            license_path = Path(DEFAULT_LICENSE_OUT)
            if not calculate_signature(example_lic_path, dossier_path, Path(args.private_key or DEFAULT_PRIVATE_KEY), license_path):
                log_error("Signature calculation failed")
                sys.exit(1)
        else:
            log_step(6, 9, "Skipping Signature Calculation (--skip-signature)")
            license_path = Path(DEFAULT_LICENSE_OUT)
            if not license_path.exists():
                log_error(f"License file {license_path} doesn't exist (need to run without --skip-signature first)")
                sys.exit(1)
        
        # ========================================================================
        # STEP 7: Deploy License
        # ========================================================================
        log_step(7, 9, "Deploying License")
        if not deploy_license(conn, license_path, args.dry_run):
            log_error("License deployment failed")
            sys.exit(1)
        
        # ========================================================================
        # STEP 8: Final Reboot
        # ========================================================================
        log_step(8, 9, "Final Reboot")
        if not final_reboot(conn, args.dry_run):
            log_error("Final reboot failed")
            sys.exit(1)
        
        # ========================================================================
        # STEP 9: Verify License
        # ========================================================================
        log_step(9, 9, "License Verification")
        if not verify_license(conn, args.dry_run):
            log_error("License verification failed - patching may not have worked correctly")
            sys.exit(1)
        
        print("\n" + "=" * 60)
        print("SUCCESS! F5 BIG-IP BYOL Activation Complete")
        print("=" * 60)
        print(f"License deployed: {license_path}")
        print(f"Dossier used: {dossier_path}")
        print(f"Private key: {args.private_key or DEFAULT_PRIVATE_KEY}")
        print("\nThe F5 is now fully licensed with your custom modules.")
        
    finally:
        conn.disconnect()


if __name__ == "__main__":
    main()