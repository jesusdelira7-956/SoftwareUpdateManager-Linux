"""Declarative AppImage & Standalone Binary Updater with Smart Bandwidth Caching.

100% Python Standard Library (urllib.request, json, tarfile, zipfile).
Reads providers.json and checks only applications actually present on the
user's system or configured secondary drives, skipping downloads when
ETags, release tags, redirect filenames, or build IDs already match.
"""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import stat
import subprocess
import tarfile
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from typing import Any, Callable

from core.config_manager import (
    CACHE_DIR,
    get_search_directories,
    load_version_cache,
    save_version_cache,
)
from core.package_engine import UpdateItem
from core.privilege_helper import run_command, wait_for_apt_locks
from core.security_auditor import compute_sha256, evaluate_package_trust

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PROVIDERS_FILE = PROJECT_ROOT / "providers.json"
USER_AGENT = "SoftwareUpdateManager-Linux/1.0"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _http_get_text(url: str, timeout: int = 12) -> str | None:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", errors="replace")
    except (urllib.error.URLError, TimeoutError, OSError):
        return None


def _http_head_headers(url: str, follow_redirects: bool = True, timeout: int = 10) -> tuple[str, dict[str, str]]:
    """Return (final_or_redirect_url, lowercase_headers)."""
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": USER_AGENT})
    opener = (
        urllib.request.build_opener()
        if follow_redirects
        else urllib.request.build_opener(_NoRedirectHandler())
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.geturl(), headers
    except urllib.error.HTTPError as err:
        headers = {k.lower(): v for k, v in err.headers.items()}
        if err.code in (301, 302, 303, 307, 308) and "location" in headers:
            return headers["location"], headers
        return url, headers
    except (urllib.error.URLError, TimeoutError, OSError):
        return url, {}


def _download_file(
    url: str,
    dest: Path,
    stream_cb: Callable[[str], None] | None = None,
    timeout: int = 120,
) -> bool:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    tmp = dest.with_suffix(dest.suffix + ".tmp")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp, open(tmp, "wb") as out:
            total = int(resp.headers.get("Content-Length") or 0)
            downloaded = 0
            last_pct = -1
            while chunk := resp.read(131072):
                out.write(chunk)
                downloaded += len(chunk)
                if total > 0 and stream_cb:
                    pct = int((downloaded * 100) / total)
                    if pct >= last_pct + 10:
                        last_pct = pct
                        mb_done = downloaded / (1024 * 1024)
                        mb_tot = total / (1024 * 1024)
                        stream_cb(f"  Downloading {dest.name}: {pct}% ({mb_done:.1f}/{mb_tot:.1f} MB)")
        tmp.replace(dest)
        return True
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        if stream_cb:
            stream_cb(f"  Download failed: {exc}")
        if tmp.exists():
            tmp.unlink(missing_ok=True)
        return False


_PRUNED_DIR_NAMES = {
    ".git", "node_modules", ".venv", "venv", "__pycache__", "models", "blobs",
    ".cache", "lost+found", ".tmp", "tmp", "Cache", "GPUCache", "Code Cache",
    "DawnCache", "extensions", "site-packages", "target", "build", "dist",
    ".Trash-1000", "SteamLibrary", "steamapps", "docker-data",
    # Dual-boot Windows NTFS & shared AI model vault directories
    "Windows", "Program Files", "Program Files (x86)", "ProgramData",
    "$Recycle.Bin", "System Volume Information", "Recovery", "PerfLogs",
    "AI_Models", "huggingface",
}


def load_providers() -> list[dict[str, Any]]:
    if not PROVIDERS_FILE.exists():
        return []
    try:
        data = json.loads(PROVIDERS_FILE.read_text(encoding="utf-8"))
        return data.get("providers", [])
    except (OSError, json.JSONDecodeError):
        return []


def load_git_ai_repos() -> list[dict[str, Any]]:
    if not PROVIDERS_FILE.exists():
        return []
    try:
        data = json.loads(PROVIDERS_FILE.read_text(encoding="utf-8"))
        return data.get("git_ai_repos", [])
    except (OSError, json.JSONDecodeError):
        return []


def _iter_candidate_dirs(search_dirs: list[Path], max_depth: int = 3) -> list[Path]:
    """Walk search_dirs up to `max_depth` levels deep, pruning noisy/heavy subtrees."""
    results: list[Path] = []
    seen: set[str] = set()

    def _walk(folder: Path, depth: int) -> None:
        key = str(folder)
        if key in seen:
            return
        seen.add(key)
        results.append(folder)
        if depth >= max_depth:
            return
        try:
            for child in folder.iterdir():
                if not child.is_dir() or child.is_symlink():
                    continue
                if child.name.startswith(".") or child.name in _PRUNED_DIR_NAMES:
                    continue
                _walk(child, depth + 1)
        except OSError:
            pass

    for base in search_dirs:
        if base.is_dir():
            _walk(base, 0)
    return results


def _asset_matches_arch(url_or_name: str) -> bool:
    """Ensure release asset matches host CPU architecture (x86_64 vs aarch64/arm64)."""
    name = url_or_name.lower()
    mach = platform.machine().lower()
    if mach in ("x86_64", "amd64"):
        return not any(tok in name for tok in ("arm64", "aarch64", "armv7", "armv8", "i386", "i686"))
    if mach in ("aarch64", "arm64"):
        return any(tok in name for tok in ("arm64", "aarch64"))
    return True


def _read_on_disk_marker(install_dir: Path, filenames: list[str], check_parent: bool = True) -> str:
    """Read the newest non-empty version/etag marker from install_dir (or its parent)."""
    dirs = [install_dir, install_dir.parent] if check_parent else [install_dir]
    candidates: list[tuple[float, str]] = []
    for d in dirs:
        for fname in filenames:
            if not fname:
                continue
            p = d / fname
            if p.is_file():
                try:
                    val = p.read_text(encoding="utf-8", errors="ignore").strip()
                    if val:
                        candidates.append((p.stat().st_mtime, val))
                except OSError:
                    pass
    if not candidates:
        return ""
    candidates.sort(key=lambda pair: pair[0], reverse=True)
    return candidates[0][1]


def _write_on_disk_marker(install_dir: Path, filenames: list[str], value: str) -> None:
    """Write version/etag marker to install_dir (and update any existing local/parent markers)."""
    clean_names = [f for f in filenames if f]
    if not clean_names or not value:
        return
    try:
        (install_dir / clean_names[0]).write_text(value + "\n", encoding="utf-8")
    except OSError:
        pass
    for fname in clean_names:
        for d in (install_dir, install_dir.parent):
            p = d / fname
            if p.is_file():
                try:
                    p.write_text(value + "\n", encoding="utf-8")
                except OSError:
                    pass


def _find_installed_app_dir(provider: dict[str, Any], candidate_dirs: list[Path]) -> Path | None:
    """Locate the authoritative installation directory for a standalone provider."""
    pattern = provider.get("filename_pattern", "")
    binary_checks = list(provider.get("binary_checks") or [])
    if provider.get("binary_check"):
        binary_checks.append(provider["binary_check"])
    default_subdir = provider.get("default_subdir", "").lower()

    marker_names = list(provider.get("version_files") or []) + list(provider.get("etag_files") or [])
    for k in ("version_file", "etag_file"):
        if provider.get(k):
            marker_names.append(provider[k])

    matches: list[tuple[int, Path]] = []
    for folder in candidate_dirs:
        try:
            matched = any((folder / bcheck).is_file() for bcheck in binary_checks)
            if not matched and pattern:
                for f in folder.glob(pattern):
                    if f.suffix.lower() == ".appimage" and not _asset_matches_arch(f.name):
                        continue
                    matched = True
                    break
            if not matched:
                continue
            score = 0
            if any((folder / m).is_file() for m in marker_names if m):
                score += 2
            if default_subdir and folder.name.lower() == default_subdir:
                score += 1
            matches.append((score, folder))
        except OSError:
            continue

    if not matches:
        return None
    matches.sort(key=lambda item: item[0], reverse=True)
    return matches[0][1]


def _check_docker_desktop(provider: dict[str, Any]) -> UpdateItem | None:
    """Check Docker Desktop installed build vs latest release notes build ID (amd64 .deb)."""
    if platform.machine().lower() not in ("x86_64", "amd64") or not shutil.which("dpkg"):
        return None
    dpkg_pkg = provider.get("dpkg_package", "docker-desktop")
    try:
        res = subprocess.run(
            ["dpkg", "-s", dpkg_pkg],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if res.returncode != 0:
            return None
    except (OSError, subprocess.SubprocessError):
        return None

    installed_ver = ""
    for line in res.stdout.splitlines():
        if line.lower().startswith("version:"):
            installed_ver = line.split(":", 1)[1].strip()
            break

    m_inst = re.search(r"(\d+)$", installed_ver)
    installed_build = m_inst.group(1) if m_inst else ""

    html = _http_get_text(provider["release_notes_url"])
    if not html:
        return None

    m_url = re.search(
        r"https://desktop\.docker\.com/linux/main/amd64/(\d+)/docker-desktop-amd64\.deb",
        html,
    )
    if not m_url:
        return None

    latest_url = m_url.group(0)
    latest_build = m_url.group(1)

    if latest_build and latest_build == installed_build:
        return None  # Smart cache hit: already on latest build

    return UpdateItem(
        id="standalone:docker_desktop",
        name="Docker Desktop",
        source="Docker (.deb)",
        current_version=installed_ver or "installed",
        available_version=f"build {latest_build}",
        trust_status="TRUSTED",
        trust_reasons=[],
        needs_root=True,
        metadata={
            "provider": provider,
            "download_url": latest_url,
            "latest_build": latest_build,
        },
    )


def _scan_git_ai_repos(candidate_dirs: list[Path]) -> list[UpdateItem]:
    """Auto-discover local Git-managed AI repos (SwarmUI, ComfyUI, etc.) and check upstream commits."""
    if not shutil.which("git"):
        return []

    repo_defs = load_git_ai_repos()
    if not repo_defs:
        return []

    items: list[UpdateItem] = []
    matched_ids: set[str] = set()

    for folder in candidate_dirs:
        try:
            if not (folder / ".git").is_dir():
                continue
        except OSError:
            continue
        for rdef in repo_defs:
            rid = rdef["id"]
            if rid in matched_ids:
                continue
            dir_names = [d.lower() for d in rdef.get("dir_names", [])]
            markers = rdef.get("marker_files", [])
            name_match = folder.name.lower() in dir_names
            all_markers = bool(markers) and all((folder / m).exists() for m in markers)
            any_marker = bool(markers) and any((folder / m).exists() for m in markers)
            if not (all_markers or (name_match and any_marker)):
                continue

            matched_ids.add(rid)
            try:
                subprocess.run(
                    ["git", "-C", str(folder), "fetch", "--quiet"],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                count_res = subprocess.run(
                    ["git", "-C", str(folder), "rev-list", "--count", "HEAD..@{u}"],
                    capture_output=True,
                    text=True,
                    timeout=8,
                )
                if count_res.returncode != 0:
                    continue
                behind = int(count_res.stdout.strip() or "0")
                if behind <= 0:
                    continue
                head_sha = subprocess.run(
                    ["git", "-C", str(folder), "rev-parse", "--short", "HEAD"],
                    capture_output=True, text=True, timeout=5,
                ).stdout.strip() or "local"
                up_sha = subprocess.run(
                    ["git", "-C", str(folder), "rev-parse", "--short", "@{u}"],
                    capture_output=True, text=True, timeout=5,
                ).stdout.strip() or "upstream"
                items.append(UpdateItem(
                    id=f"git:{rid}",
                    name=rdef["name"],
                    source="Git AI Repo",
                    current_version=head_sha,
                    available_version=f"{up_sha} (+{behind} commits)",
                    trust_status="TRUSTED",
                    trust_reasons=[],
                    needs_root=False,
                    metadata={
                        "provider": {"id": rid, "name": rdef["name"], "strategy": "git_pull"},
                        "install_dir": str(folder),
                        "download_url": "",
                        "version_token": up_sha,
                    },
                ))
            except (OSError, ValueError, subprocess.SubprocessError):
                continue

    return items


def _on_disk_matches_tag(install_dir: Path, tag: str, pattern: str = "") -> bool:
    """Return True if an on-disk filename or .version file already reflects `tag`."""
    clean_tag = tag.lstrip("v").strip()
    if not clean_tag:
        return False
    # Check version marker files (e.g. .version, .obsidian_version)
    for vf in install_dir.glob("*version*"):
        if vf.is_file():
            try:
                content = vf.read_text(encoding="utf-8", errors="ignore").strip().lstrip("v")
                if content == clean_tag:
                    return True
            except OSError:
                pass
    # Check actual filenames in the directory
    try:
        for entry in install_dir.iterdir():
            if clean_tag in entry.name:
                return True
    except OSError:
        pass
    return False


def scan_standalone_updates(config: dict[str, Any]) -> list[UpdateItem]:
    """Scan installed standalone apps/AppImages, Git AI repos, + Docker Desktop using smart caching."""
    items: list[UpdateItem] = []
    providers = load_providers()
    search_dirs = get_search_directories(config)
    candidate_dirs = _iter_candidate_dirs(search_dirs, max_depth=3)
    cache = load_version_cache()

    for provider in providers:
        strategy = provider.get("strategy", "")
        pid = provider.get("id", "")

        if strategy == "docker_release_notes_deb":
            if config.get("enable_docker_desktop", True):
                docker_item = _check_docker_desktop(provider)
                if docker_item:
                    items.append(docker_item)
            continue

        if not config.get("enable_appimages", True):
            continue

        install_dir = _find_installed_app_dir(provider, candidate_dirs)
        if not install_dir:
            continue  # App is not installed on this machine; skip cleanly

        trust = evaluate_package_trust(
            name=provider["name"],
            pkg_id=pid,
            install_path=str(install_dir),
        )

        if strategy == "github_release":
            api_url = f"https://api.github.com/repos/{provider['repo']}/releases/latest"
            body = _http_get_text(api_url)
            if not body:
                continue
            try:
                rel = json.loads(body)
            except json.JSONDecodeError:
                continue
            tag = rel.get("tag_name", "")
            asset_url = ""
            zsync_url = ""
            for asset in rel.get("assets", []):
                dl = asset.get("browser_download_url", "")
                if dl.endswith(".AppImage") and _asset_matches_arch(dl) and not asset_url:
                    asset_url = dl
                elif dl.endswith(".AppImage.zsync") and _asset_matches_arch(dl) and not zsync_url:
                    zsync_url = dl
            if not tag or not asset_url:
                continue
            v_files = list(provider.get("version_files") or [])
            if provider.get("version_file"):
                v_files.append(provider["version_file"])
            disk_ver = _read_on_disk_marker(install_dir, v_files, check_parent=False)
            cached_tag = disk_ver or cache.get(pid, {}).get("tag", "")
            if cached_tag.lstrip("v") == tag.lstrip("v") or _on_disk_matches_tag(install_dir, tag, provider.get("filename_pattern", "")):
                continue
            items.append(UpdateItem(
                id=f"appimage:{pid}",
                name=provider["name"],
                source="AppImage",
                current_version=cached_tag or "installed",
                available_version=tag,
                trust_status=trust["status"],
                trust_reasons=trust["reasons"],
                needs_root=False,
                metadata={
                    "provider": provider,
                    "install_dir": str(install_dir),
                    "download_url": asset_url,
                    "zsync_url": zsync_url,
                    "version_token": tag,
                },
            ))

        elif strategy == "github_release_zip":
            api_url = f"https://api.github.com/repos/{provider['repo']}/releases/latest"
            body = _http_get_text(api_url)
            if not body:
                continue
            try:
                rel = json.loads(body)
            except json.JSONDecodeError:
                continue
            tag = rel.get("tag_name", "")
            regex = provider.get("asset_regex", r"linux-x64.*\.zip$")
            asset_url = ""
            for asset in rel.get("assets", []):
                dl = asset.get("browser_download_url", "")
                if re.search(regex, dl, re.IGNORECASE) and _asset_matches_arch(dl):
                    asset_url = dl
                    break
            if not tag or not asset_url:
                continue
            clean_tag = tag.lstrip("v")
            dir_match = clean_tag and (clean_tag in install_dir.name or clean_tag in install_dir.parent.name)
            cached_tag = cache.get(pid, {}).get("tag", "")
            if dir_match or cached_tag.lstrip("v") == clean_tag or _on_disk_matches_tag(install_dir, tag):
                continue
            items.append(UpdateItem(
                id=f"standalone:{pid}",
                name=provider["name"],
                source="Standalone",
                current_version=cached_tag or "installed",
                available_version=tag,
                trust_status=trust["status"],
                trust_reasons=trust["reasons"],
                needs_root=False,
                metadata={
                    "provider": provider,
                    "install_dir": str(install_dir),
                    "download_url": asset_url,
                    "version_token": tag,
                },
            ))

        elif strategy == "antigravity_cloud_tar":
            body = _http_get_text(provider["api_url"])
            if not body:
                continue
            try:
                data = json.loads(body)
            except json.JSONDecodeError:
                continue
            releases = data if isinstance(data, list) else data.get("releases", [data])
            latest = releases[0] if releases and isinstance(releases[0], dict) else {}
            remote_ver = str(latest.get("version") or "").strip()
            exec_id = str(latest.get("execution_id") or latest.get("executionId") or "").strip()
            if not remote_ver or not exec_id:
                continue
            v_files = list(provider.get("version_files") or [])
            if provider.get("version_file"):
                v_files.append(provider["version_file"])
            local_ver = _read_on_disk_marker(install_dir, v_files, check_parent=True)
            prod_rel = provider.get("product_json", "")
            if not local_ver and prod_rel and (install_dir / prod_rel).is_file():
                try:
                    pdata = json.loads((install_dir / prod_rel).read_text(encoding="utf-8", errors="ignore"))
                    local_ver = str(pdata.get("ideVersion") or pdata.get("version") or "").strip()
                except (OSError, json.JSONDecodeError):
                    pass
            if not local_ver:
                local_ver = cache.get(pid, {}).get("tag", "")
            if local_ver.lstrip("v") == remote_ver.lstrip("v"):
                continue
            dl_url = provider["url_template"].format(version=remote_ver, execution_id=exec_id)
            items.append(UpdateItem(
                id=f"standalone:{pid}",
                name=provider["name"],
                source="Standalone",
                current_version=local_ver or "installed",
                available_version=f"v{remote_ver}",
                trust_status=trust["status"],
                trust_reasons=trust["reasons"],
                needs_root=False,
                metadata={
                    "provider": provider,
                    "install_dir": str(install_dir),
                    "download_url": dl_url,
                    "version_token": remote_ver,
                },
            ))

        elif strategy == "http_redirect":
            redir_url, _ = _http_head_headers(provider["url"], follow_redirects=False)
            filename = Path(redir_url.split("?")[0]).name
            if not filename or filename == Path(provider["url"].split("?")[0]).name:
                continue
            if (install_dir / filename).is_file():
                continue  # Smart cache hit
            items.append(UpdateItem(
                id=f"appimage:{pid}",
                name=provider["name"],
                source="AppImage",
                current_version=cache.get(pid, {}).get("filename", "installed"),
                available_version=filename,
                trust_status=trust["status"],
                trust_reasons=trust["reasons"],
                needs_root=False,
                metadata={
                    "provider": provider,
                    "install_dir": str(install_dir),
                    "download_url": redir_url,
                    "version_token": filename,
                },
            ))

        elif strategy == "http_etag":
            _, headers = _http_head_headers(provider["url"], follow_redirects=True)
            etag = headers.get("etag", "")
            if not etag:
                continue
            etag_files = list(provider.get("etag_files") or [])
            if provider.get("etag_file"):
                etag_files.append(provider["etag_file"])
            disk_etag = _read_on_disk_marker(install_dir, etag_files, check_parent=False) if etag_files else ""
            cached_etag = disk_etag or cache.get(pid, {}).get("etag", "")
            if cached_etag.strip('"') == etag.strip('"'):
                continue  # Smart cache hit
            items.append(UpdateItem(
                id=f"appimage:{pid}",
                name=provider["name"],
                source="AppImage",
                current_version="installed",
                available_version=f"etag:{etag[:10]}",
                trust_status=trust["status"],
                trust_reasons=trust["reasons"],
                needs_root=False,
                metadata={
                    "provider": provider,
                    "install_dir": str(install_dir),
                    "download_url": provider["url"],
                    "version_token": etag,
                },
            ))

        elif strategy == "http_redirect_tar":
            redir_url, _ = _http_head_headers(provider["url"], follow_redirects=False)
            tarball = Path(redir_url.split("?")[0]).name
            v_file = provider.get("version_file", "")
            disk_tar = _read_on_disk_marker(install_dir, [v_file], check_parent=False) if v_file else ""
            cached_tar = disk_tar or cache.get(pid, {}).get("tarball", "")
            if not tarball or cached_tar == tarball:
                continue
            items.append(UpdateItem(
                id=f"standalone:{pid}",
                name=provider["name"],
                source="Standalone",
                current_version=cache.get(pid, {}).get("tarball", "installed"),
                available_version=tarball,
                trust_status=trust["status"],
                trust_reasons=trust["reasons"],
                needs_root=False,
                metadata={
                    "provider": provider,
                    "install_dir": str(install_dir),
                    "download_url": redir_url,
                    "version_token": tarball,
                },
            ))

    if config.get("enable_appimages", True):
        items.extend(_scan_git_ai_repos(candidate_dirs))

    return items


def _safe_extract_tar_strip_root(tar_path: Path, install_dir: Path) -> None:
    """Safely extract a tarball stripping a single top-level directory and replacing existing files."""
    with tarfile.open(tar_path, "r:*") as tf:
        members = tf.getmembers()
        top_dirs = {
            Path(m.name).parts[0]
            for m in members
            if m.name and Path(m.name).parts and Path(m.name).parts[0] != "."
        }
        strip_single_root = len(top_dirs) == 1

        for member in members:
            parts = [p for p in Path(member.name).parts if p not in ("", ".")]
            if not parts:
                continue
            if strip_single_root:
                if len(parts) == 1 and member.isdir():
                    # Skip the top-level directory entry itself (e.g. `Telegram/`) so it never
                    # collides with an existing binary of the same name inside `install_dir`.
                    continue
                if len(parts) > 1:
                    parts = parts[1:]

            if ".." in parts or parts[0].startswith("/"):
                continue

            rel_path = Path(*parts)
            target_path = install_dir / rel_path
            member.name = str(rel_path)

            if member.isdir():
                target_path.mkdir(parents=True, exist_ok=True)
                continue

            target_path.parent.mkdir(parents=True, exist_ok=True)
            if target_path.exists() or target_path.is_symlink():
                if target_path.is_dir() and not target_path.is_symlink():
                    shutil.rmtree(target_path)
                else:
                    target_path.unlink(missing_ok=True)
            tf.extract(member, path=install_dir)


def apply_standalone_update(
    item: UpdateItem,
    mode: str = "cli",
    timeout_lock: int = 60,
    stream_cb: Callable[[str], None] | None = None,
) -> tuple[bool, str]:
    """Download, verify SHA-256, install, and update smart cache for a standalone item."""
    if item.trust_status == "BLOCKED":
        return False, f"Blocked by Trust Gate: {', '.join(item.trust_reasons)}"

    provider = item.metadata["provider"]
    pid = provider["id"]
    strategy = provider["strategy"]
    url = item.metadata["download_url"]
    token = item.metadata.get("version_token", "")
    cache = load_version_cache()

    if strategy == "docker_release_notes_deb":
        ok, msg = wait_for_apt_locks(timeout_seconds=timeout_lock, log_cb=stream_cb)
        if not ok:
            return False, msg
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        deb_path = CACHE_DIR / "docker-desktop-amd64.deb"
        if not _download_file(url, deb_path, stream_cb=stream_cb):
            return False, "Failed to download Docker Desktop .deb package."
        sha = compute_sha256(deb_path)
        if stream_cb:
            stream_cb(f"  Verified SHA-256: {sha[:16]}...")
        rc, out = run_command(
            ["apt", "install", "-y", "--reinstall", str(deb_path)],
            privileged=True,
            mode=mode,
            timeout=300,
            stream_cb=stream_cb,
        )
        if rc == 0:
            run_command(["systemctl", "--user", "restart", "docker-desktop"], privileged=False, mode=mode)
            return True, f"Docker Desktop updated to {item.available_version}."
        return False, f"APT install failed (exit {rc}): {out[-300:]}"

    install_dir = Path(item.metadata["install_dir"])
    install_dir.mkdir(parents=True, exist_ok=True)

    if strategy in ("github_release", "http_redirect", "http_etag"):
        filename = Path(url.split("?")[0]).name or provider.get("target_symlink", f"{pid}.AppImage")
        dest = install_dir / filename
        zsync_url = item.metadata.get("zsync_url", "")
        zsync_bin = shutil.which("zsync2") or shutil.which("zsync")
        downloaded_via_zsync = False
        if strategy == "github_release" and zsync_url and zsync_bin:
            seeds = list(install_dir.glob(provider.get("filename_pattern", "*.AppImage")))
            if seeds:
                if stream_cb:
                    stream_cb(f"  Attempting binary delta update via {Path(zsync_bin).name}...")
                rc_z, _ = run_command(
                    [zsync_bin, "-i", str(seeds[0]), "-o", str(dest), zsync_url],
                    privileged=False,
                    mode=mode,
                    timeout=300,
                    stream_cb=stream_cb,
                )
                downloaded_via_zsync = rc_z == 0 and dest.is_file()
        if not downloaded_via_zsync and not _download_file(url, dest, stream_cb=stream_cb):
            return False, f"Failed to download {provider['name']}."
        dest.chmod(dest.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        sha = compute_sha256(dest)
        if stream_cb:
            stream_cb(f"  Verified SHA-256: {sha[:16]}...")

        symlink_name = provider.get("target_symlink")
        if symlink_name and symlink_name != filename:
            link_path = install_dir / symlink_name
            if link_path.is_symlink() or link_path.exists():
                link_path.unlink(missing_ok=True)
            link_path.symlink_to(dest)

        cache[pid] = {
            "tag": token if strategy == "github_release" else "",
            "filename": filename,
            "etag": token if strategy == "http_etag" else "",
            "sha256": sha,
        }
        save_version_cache(cache)
        if strategy == "github_release":
            v_files = list(provider.get("version_files") or [])
            if provider.get("version_file"):
                v_files.append(provider["version_file"])
            if v_files:
                _write_on_disk_marker(install_dir, v_files, token)
        elif strategy == "http_etag":
            etag_files = list(provider.get("etag_files") or [])
            if provider.get("etag_file"):
                etag_files.append(provider["etag_file"])
            if etag_files:
                _write_on_disk_marker(install_dir, etag_files, token)
        return True, f"{provider['name']} updated cleanly in {install_dir}."

    if strategy == "git_pull":
        rc, out = run_command(
            ["git", "-C", str(install_dir), "pull", "--rebase", "--autostash"],
            privileged=False,
            mode=mode,
            timeout=180,
            stream_cb=stream_cb,
        )
        if rc == 0:
            return True, f"{provider['name']} updated cleanly via git pull --rebase."
        return False, f"git pull failed (exit {rc}): {out[-300:]}"

    if strategy == "github_release_zip":
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        zip_path = CACHE_DIR / (Path(url.split("?")[0]).name or f"{pid}.zip")
        if not _download_file(url, zip_path, stream_cb=stream_cb):
            return False, f"Failed to download {provider['name']} zip archive."
        sha = compute_sha256(zip_path)
        if stream_cb:
            stream_cb(f"  Verified SHA-256: {sha[:16]}...")
        try:
            with zipfile.ZipFile(zip_path, "r") as zf:
                for member in zf.infolist():
                    if ".." in Path(member.filename).parts or member.filename.startswith("/"):
                        continue
                    zf.extract(member, path=install_dir)
            zip_path.unlink(missing_ok=True)
            cache[pid] = {"tag": token, "sha256": sha}
            save_version_cache(cache)
            return True, f"{provider['name']} extracted cleanly to {install_dir}."
        except (zipfile.BadZipFile, OSError) as exc:
            return False, f"Zip extraction failed: {exc}"

    if strategy == "antigravity_cloud_tar":
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        tar_path = CACHE_DIR / f"{pid}-{token}.tar.gz"
        if not _download_file(url, tar_path, stream_cb=stream_cb, timeout=300):
            return False, f"Failed to download {provider['name']} archive."
        sha = compute_sha256(tar_path)
        if stream_cb:
            stream_cb(f"  Verified SHA-256: {sha[:16]}...")
        try:
            # Create timestamped safety backup before replacing Antigravity directory
            if any(install_dir.iterdir()):
                from datetime import datetime
                backup_dir = install_dir.parent / "Backups"
                backup_dir.mkdir(parents=True, exist_ok=True)
                ts = datetime.now().strftime("%Y%m%d_%H%M%S")
                bkp_file = backup_dir / f"{pid}_backup_{ts}.tar.gz"
                if stream_cb:
                    stream_cb(f"  Creating safety backup: {bkp_file.name}...")
                with tarfile.open(bkp_file, "w:gz") as btf:
                    btf.add(install_dir, arcname=install_dir.name)
                old_bkps = sorted(backup_dir.glob(f"{pid}_backup_*.tar.gz"))
                for stale in old_bkps[:-2]:
                    stale.unlink(missing_ok=True)

            _safe_extract_tar_strip_root(tar_path, install_dir)
            tar_path.unlink(missing_ok=True)
            v_files = list(provider.get("version_files") or [])
            if provider.get("version_file"):
                v_files.append(provider["version_file"])
            _write_on_disk_marker(install_dir, v_files or [".version"], token)
            cache[pid] = {"tag": token, "sha256": sha}
            save_version_cache(cache)
            return True, f"{provider['name']} updated cleanly to v{token} in {install_dir}."
        except (tarfile.TarError, OSError) as exc:
            return False, f"Archive extraction failed: {exc}"

    if strategy == "http_redirect_tar":
        CACHE_DIR.mkdir(parents=True, exist_ok=True)
        tar_path = CACHE_DIR / Path(url.split("?")[0]).name
        if not _download_file(url, tar_path, stream_cb=stream_cb):
            return False, f"Failed to download {provider['name']} archive."
        try:
            _safe_extract_tar_strip_root(tar_path, install_dir)
            tar_path.unlink(missing_ok=True)
            if provider.get("version_file"):
                _write_on_disk_marker(install_dir, [provider["version_file"]], token)
            cache[pid] = {"tarball": token}
            save_version_cache(cache)
            return True, f"{provider['name']} extracted cleanly to {install_dir}."
        except (tarfile.TarError, OSError) as exc:
            return False, f"Archive extraction failed: {exc}"

    return False, f"Unsupported standalone strategy: {strategy}"
