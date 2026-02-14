"""
Auto-install penetration testing tools when not present.
- Downloadable binaries (nuclei, gobuster): fetched from GitHub releases into a local bin dir.
- System tools (nmap, nikto, openssl, curl, dig, whois): installed via package manager (brew/apt).
"""
import os
import platform
import shutil
import subprocess
import sys
import zipfile
import tarfile
import urllib.request
import json
from pathlib import Path


def _tools_bin_dir() -> Path:
    """Directory where we install downloaded binaries (nuclei, gobuster)."""
    base = Path(os.environ.get("HACKING_AGENT_TOOLS_DIR", Path.home() / ".local" / "share" / "hacking-agent"))
    return base / "bin"


def _platform_key() -> tuple[str, str]:
    """Return (os_key, arch) for asset matching. os: darwin, linux, windows. arch: amd64, arm64."""
    uname = sys.platform
    machine = platform.machine().lower()
    if uname == "darwin":
        os_key = "darwin"  # nuclei uses "macOS", gobuster uses "Darwin"
        arch = "arm64" if machine in ("arm64", "aarch64") else "amd64"
    elif uname == "linux":
        os_key = "linux"
        arch = "arm64" if machine in ("arm64", "aarch64") else "amd64"
    else:
        os_key = "windows"
        arch = "arm64" if machine in ("arm64", "aarch64") else "amd64"
    return os_key, arch


def _which_in_path(cmd: str, path_extra: str | None = None) -> str | None:
    """Return path to executable, checking PATH and optionally path_extra first."""
    if path_extra:
        extra_dir = Path(path_extra)
        if extra_dir.is_dir():
            exe = extra_dir / cmd
            if exe.is_file() and os.access(exe, os.X_OK):
                return str(exe)
            if sys.platform == "win32":
                exe = extra_dir / f"{cmd}.exe"
                if exe.is_file():
                    return str(exe)
    return shutil.which(cmd)


def resolve_tool(cmd: str) -> str | None:
    """
    Return path to tool: first in our tools_bin dir, then in system PATH.
    Use this instead of which() when calling tools that we might have auto-installed.
    """
    bin_dir = _tools_bin_dir()
    return _which_in_path(cmd, str(bin_dir))


# --- GitHub release download ---

def _github_latest_release(repo: str) -> dict:
    """Fetch latest release info from GitHub API. repo e.g. 'projectdiscovery/nuclei'."""
    url = f"https://api.github.com/repos/{repo}/releases/latest"
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github.v3+json"})
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read().decode())


def _download_file(url: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(url, timeout=60) as r:
        dest.write_bytes(r.read())


def _install_nuclei(force: bool = False) -> bool:
    """Download nuclei from GitHub releases into tools_bin."""
    bin_dir = _tools_bin_dir()
    bin_path = bin_dir / ("nuclei.exe" if sys.platform == "win32" else "nuclei")
    if bin_path.exists() and not force:
        return True
    os_key, arch = _platform_key()
    # nuclei assets: nuclei_3.4.0_linux_amd64.zip, nuclei_3.4.0_macOS_arm64.zip
    release = _github_latest_release("projectdiscovery/nuclei")
    tag = release["tag_name"].lstrip("v")
    os_asset = "macOS" if os_key == "darwin" else os_key
    pattern = f"nuclei_{tag}_{os_asset}_{arch}"
    for asset in release.get("assets", []):
        name = asset.get("name", "")
        if name.startswith("nuclei_") and (os_asset in name or os_key in name) and arch in name and name.endswith(".zip"):
            _download_file(asset["browser_download_url"], bin_dir / name)
            with zipfile.ZipFile(bin_dir / name) as z:
                z.extractall(bin_dir)
            (bin_dir / name).unlink(missing_ok=True)
            # Find extracted binary (root or in subdir)
            for f in bin_dir.rglob("nuclei*"):
                if f.is_file() and (f.suffix == "" or f.suffix == ".exe") and f != bin_path:
                    if bin_path.exists():
                        bin_path.unlink()
                    f.rename(bin_path)
                    break
            if bin_path.exists():
                os.chmod(bin_path, 0o755)
                return True
            return False
    return False


def _install_gobuster(force: bool = False) -> bool:
    """Download gobuster from GitHub releases into tools_bin."""
    bin_dir = _tools_bin_dir()
    bin_path = bin_dir / ("gobuster.exe" if sys.platform == "win32" else "gobuster")
    if bin_path.exists() and not force:
        return True
    os_key, arch = _platform_key()
    # gobuster: gobuster_Darwin_arm64.tar.gz, gobuster_Linux_x86_64.tar.gz
    release = _github_latest_release("OJ/gobuster")
    os_name = "Darwin" if os_key == "darwin" else "Linux" if os_key == "linux" else "Windows"
    arch_go = "x86_64" if arch == "amd64" else arch
    for asset in release.get("assets", []):
        name = asset.get("name", "")
        if os_name in name and arch_go in name and (name.endswith(".tar.gz") or name.endswith(".zip")):
            _download_file(asset["browser_download_url"], bin_dir / name)
            if name.endswith(".tar.gz"):
                with tarfile.open(bin_dir / name) as t:
                    t.extractall(bin_dir)
            else:
                with zipfile.ZipFile(bin_dir / name) as z:
                    z.extractall(bin_dir)
            (bin_dir / name).unlink(missing_ok=True)
            # Find extracted binary (might be in subdir)
            for f in bin_dir.rglob("gobuster*"):
                if f.is_file() and (f.suffix == "" or f.suffix == ".exe"):
                    if f != bin_path:
                        f.rename(bin_path)
                    os.chmod(bin_path, 0o755)
                    return True
            return False
    return False


def _run_package_manager(args: list[str], timeout: int = 120) -> bool:
    """Run package manager command; return True if success."""
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return r.returncode == 0
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return False


def _install_via_brew(packages: list[str]) -> bool:
    """Install via Homebrew (macOS/Linux)."""
    return _run_package_manager(["brew", "install"] + packages)


def _install_via_apt(packages: list[str]) -> bool:
    """Install via apt (Debian/Ubuntu). May require sudo."""
    if shutil.which("apt-get") is None:
        return False
    if _run_package_manager(["apt-get", "update", "-qq"]) or _run_package_manager(["sudo", "-n", "apt-get", "update", "-qq"]):
        if _run_package_manager(["apt-get", "install", "-y", "-qq"] + packages):
            return True
        if _run_package_manager(["sudo", "-n", "apt-get", "install", "-y", "-qq"] + packages):
            return True
    return False


def _install_system_tool(name: str, brew_pkg: str | None, apt_pkg: str | None) -> bool:
    """Try to install via brew or apt. brew_pkg/apt_pkg may differ from binary name (e.g. dig -> dnsutils)."""
    if brew_pkg and _run_package_manager(["brew", "install", brew_pkg]):
        return True
    if apt_pkg and _install_via_apt([apt_pkg]):
        return True
    return False


# Tool definitions: name -> (download_installer | None, brew_pkg, apt_pkg)
_TOOLS = {
    "nmap": (None, "nmap", "nmap"),
    "nikto": (None, "nikto", "nikto"),
    "openssl": (None, "openssl", "openssl"),
    "curl": (None, "curl", "curl"),
    "dig": (None, "bind", "dnsutils"),
    "nslookup": (None, "bind", "dnsutils"),
    "whois": (None, "whois", "whois"),
    "nuclei": (_install_nuclei, None, None),
    "gobuster": (_install_gobuster, None, None),
    "sqlmap": (None, "sqlmap", "sqlmap"),
    "dalfox": (None, "dalfox", None),
    "zap": (None, "zaproxy", None),
    "ffuf": (None, "ffuf", "ffuf"),
}


def ensure_tool(name: str, install_if_missing: bool = True) -> bool:
    """
    Ensure tool is available. If not and install_if_missing, try to install.
    Returns True if tool is now available (was already or installed).
    """
    if name not in _TOOLS:
        return False
    # Check our bin first, then PATH
    if resolve_tool(name):
        return True
    if not install_if_missing:
        return False
    download_fn, brew_pkg, apt_pkg = _TOOLS[name]
    if download_fn:
        try:
            return download_fn(force=False)
        except Exception:
            return False
    return _install_system_tool(name, brew_pkg, apt_pkg)


def ensure_all_tools(install_if_missing: bool = True, verbose: bool = True) -> dict[str, bool]:
    """
    Ensure all penetration testing tools are available. Install missing ones when install_if_missing.
    Returns dict tool_name -> True if available, False otherwise.
    """
    bin_dir = _tools_bin_dir()
    if verbose and (install_if_missing or not bin_dir.exists()):
        print("Checking penetration testing tools...", file=sys.stderr)
    results = {}
    for name in _TOOLS:
        if resolve_tool(name):
            results[name] = True
            continue
        if install_if_missing:
            if verbose:
                print(f"  Installing {name}...", file=sys.stderr)
            try:
                ok = ensure_tool(name, install_if_missing=True)
                results[name] = ok
                if verbose and ok:
                    print(f"  Installed {name}.", file=sys.stderr)
                elif verbose and not ok:
                    print(f"  Could not install {name} (will skip if needed).", file=sys.stderr)
            except Exception as e:
                if verbose:
                    print(f"  Install failed for {name}: {e}", file=sys.stderr)
                results[name] = False
        else:
            results[name] = False
    return results


def get_tools_path_prefix() -> str:
    """Return PATH prefix that includes our tools bin dir, for subprocess env."""
    bin_dir = _tools_bin_dir()
    if not bin_dir.is_dir():
        return ""
    return str(bin_dir) + os.pathsep
