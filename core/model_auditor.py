"""Built-In AI Model Weight Security Auditor (100% Python Standard Library, Read-Only).

Inspects downloaded local AI models without ever calling pickle.load() or torch.load():
  - Pickle / PyTorch (.pkl, .pt, .pth, .bin, .ckpt) via pickletools.genops()
  - GGUF (.gguf & Ollama sha256-* blobs) binary header, tensor counts, chat_template SSTI, WASM
  - Safetensors (.safetensors) header size & tensor data_offsets bounds
  - HuggingFace config.json (auto_map / trust_remote_code) & tokenizer_config.json (SSTI)
  - Checks if OpenSSF Sigstore `model-signing` CLI is available
"""

from __future__ import annotations

import io
import json
import os
import pickletools
import re
import shutil
import struct
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, BinaryIO

from core.config_manager import get_search_directories, load_config

GGUF_MAGIC = b"GGUF"
WASM_MAGIC = b"\x00asm"
PICKLE_EXTS = {".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt", ".joblib", ".dill"}
SAFETENSORS_EXTS = {".safetensors"}
MODEL_CONFIG_NAMES = {"config.json", "tokenizer_config.json"}
PRUNED_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".Trash-1000", "lost+found"}

DANGEROUS_PICKLE_MODULES = {
    "os", "posix", "nt", "subprocess", "sys", "shutil", "socket",
    "urllib", "urllib.request", "http", "http.client", "ctypes", "runpy", "importlib", "pty",
}
DANGEROUS_PICKLE_BUILTINS = {"eval", "exec", "compile", "__import__", "open", "getattr", "setattr"}

SSTI_RE = re.compile(r"__(?:class|mro|subclasses|globals|builtins|import|base|init)__|\b(?:os\.popen|os\.system|subprocess\.)")
INJECTION_RE = re.compile(r"(?i)(?:ignore\s+(?:all\s+)?previous\s+instructions|\b(?:curl|wget)\s+https?://|\brm\s+-rf\s+/)")
_GGUF_SCALAR_SIZES = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}


@dataclass
class ModelFinding:
    severity: str
    category: str
    target: str
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _inspect_pickle_bytes(data: bytes, target: str) -> list[ModelFinding]:
    hits: list[str] = []
    recent: list[str] = []
    try:
        for op, arg, _ in pickletools.genops(io.BytesIO(data)):
            if op.name in ("SHORT_BINUNICODE", "BINUNICODE", "UNICODE", "STRING", "SHORT_BINSTRING", "BINSTRING"):
                if isinstance(arg, (str, bytes)):
                    s = arg.decode("utf-8", errors="ignore") if isinstance(arg, bytes) else arg
                    recent.append(s)
                    if len(recent) > 6:
                        recent.pop(0)
            elif op.name in ("GLOBAL", "INST"):
                parts = str(arg or "").split()
                mod = parts[0] if parts else ""
                attr = parts[1] if len(parts) > 1 else ""
                if mod in DANGEROUS_PICKLE_MODULES or (mod in ("builtins", "__builtin__") and attr in DANGEROUS_PICKLE_BUILTINS):
                    hits.append(f"{mod}.{attr}".strip("."))
            elif op.name == "STACK_GLOBAL" and len(recent) >= 2:
                mod, attr = recent[-2], recent[-1]
                if mod in DANGEROUS_PICKLE_MODULES or (mod in ("builtins", "__builtin__") and attr in DANGEROUS_PICKLE_BUILTINS):
                    hits.append(f"{mod}.{attr}")
    except Exception:  # noqa: BLE001
        return [ModelFinding("MEDIUM", "Pickle Integrity", target, "Truncated or malformed pickle stream.")]

    if hits:
        return [ModelFinding("CRITICAL", "Pickle RCE", target, f"Executable opcodes on load: {', '.join(sorted(set(hits))[:8])}")]
    return []


def scan_pickle_model(path: Path) -> list[ModelFinding]:
    findings: list[ModelFinding] = []
    try:
        with open(path, "rb") as fh:
            magic = fh.read(4)
    except OSError:
        return findings

    if magic[:2] == b"PK" and zipfile.is_zipfile(path):
        try:
            with zipfile.ZipFile(path, "r") as zf:
                for member in zf.namelist():
                    if member.endswith(".pkl") and zf.getinfo(member).file_size <= 25 * 1024 * 1024:
                        findings.extend(_inspect_pickle_bytes(zf.read(member), f"{path}:{member}"))
                py_files = [m for m in zf.namelist() if m.endswith(".py")]
                if py_files:
                    findings.append(ModelFinding("HIGH", "Model Supply Chain", str(path), f"Embedded Python scripts: {', '.join(py_files[:5])}"))
        except (zipfile.BadZipFile, OSError):
            pass
    elif (len(magic) >= 2 and magic[0] == 0x80 and 2 <= magic[1] <= 5) or path.suffix.lower() in (".pkl", ".pickle"):
        try:
            if path.stat().st_size <= 25 * 1024 * 1024:
                findings.extend(_inspect_pickle_bytes(path.read_bytes(), str(path)))
        except OSError:
            pass
    return findings


def _read_gguf_str(fh: BinaryIO, max_len: int = 2 * 1024 * 1024) -> str:
    raw_len = fh.read(8)
    if len(raw_len) < 8:
        raise ValueError("Truncated GGUF string length")
    (slen,) = struct.unpack("<Q", raw_len)
    if slen > max_len:
        raise ValueError(f"Abnormally large GGUF string ({slen})")
    raw = fh.read(slen)
    if len(raw) < slen:
        raise ValueError("Truncated GGUF string")
    return raw.decode("utf-8", errors="replace")


def _skip_gguf_val(fh: BinaryIO, vtype: int, capture: bool = False) -> str | None:
    if vtype in _GGUF_SCALAR_SIZES:
        fh.read(_GGUF_SCALAR_SIZES[vtype])
        return None
    if vtype == 8:
        val = _read_gguf_str(fh)
        return val if capture else None
    if vtype == 9:
        hdr = fh.read(12)
        if len(hdr) < 12:
            raise ValueError("Truncated GGUF array")
        elem_type, count = struct.unpack("<IQ", hdr)
        if count > 5_000_000:
            raise ValueError(f"Abnormally large GGUF array ({count})")
        if elem_type in _GGUF_SCALAR_SIZES:
            fh.seek(count * _GGUF_SCALAR_SIZES[elem_type], os.SEEK_CUR)
            return None
        for _ in range(count):
            _skip_gguf_val(fh, elem_type, capture=False)
        return None
    raise ValueError(f"Unknown GGUF type {vtype}")


def scan_gguf_model(path: Path) -> list[ModelFinding]:
    findings: list[ModelFinding] = []
    try:
        with open(path, "rb") as fh:
            hdr = fh.read(24)
            if len(hdr) < 24 or hdr[:4] != GGUF_MAGIC:
                return findings
            version, tensor_count, kv_count = struct.unpack("<IQQ", hdr[4:24])
            if version not in (1, 2, 3):
                findings.append(ModelFinding("HIGH", "GGUF Integrity", str(path), f"Unexpected GGUF version {version}"))
            if tensor_count > 100_000 or kv_count > 50_000:
                findings.append(ModelFinding("CRITICAL", "GGUF Integrity", str(path), f"Absurd tensor/KV count ({tensor_count}/{kv_count})"))
                return findings
            for _ in range(min(kv_count, 500)):
                key = _read_gguf_str(fh, max_len=4096)
                raw_t = fh.read(4)
                if len(raw_t) < 4:
                    break
                (vtype,) = struct.unpack("<I", raw_t)
                cap = "template" in key.lower() or "wasm" in key.lower() or key.startswith("general.")
                val = _skip_gguf_val(fh, vtype, capture=cap)
                if "wasm" in key.lower():
                    findings.append(ModelFinding("HIGH", "GGUF Tokenizer", str(path), f"Embedded WASM key `{key}`"))
                if val:
                    if WASM_MAGIC.decode("latin1") in val:
                        findings.append(ModelFinding("CRITICAL", "GGUF Tokenizer", str(path), f"Embedded WASM binary in `{key}`"))
                    if SSTI_RE.search(val):
                        findings.append(ModelFinding("CRITICAL", "GGUF Template SSTI", str(path), f"Jinja2 SSTI gadget in `{key}`"))
                    if INJECTION_RE.search(val):
                        findings.append(ModelFinding("HIGH", "GGUF Metadata Injection", str(path), f"Suspicious instruction/command in `{key}`"))
    except (OSError, ValueError, struct.error) as exc:
        findings.append(ModelFinding("MEDIUM", "GGUF Integrity", str(path), f"Header parse warning: {exc}"))
    return findings


def scan_safetensors_model(path: Path) -> list[ModelFinding]:
    findings: list[ModelFinding] = []
    try:
        fsize = path.stat().st_size
        with open(path, "rb") as fh:
            raw_n = fh.read(8)
            if len(raw_n) < 8:
                return findings
            (hlen,) = struct.unpack("<Q", raw_n)
            if hlen > 100 * 1024 * 1024 or 8 + hlen > fsize:
                return [ModelFinding("CRITICAL", "Safetensors Integrity", str(path), f"Out-of-bounds header length {hlen}")]
            hdr = json.loads(fh.read(hlen).decode("utf-8", errors="strict"))
            if not isinstance(hdr, dict):
                return findings
            data_sz = fsize - (8 + hlen)
            oob = [
                k for k, v in hdr.items()
                if isinstance(v, dict) and isinstance(v.get("data_offsets"), list) and len(v["data_offsets"]) == 2
                and (v["data_offsets"][0] < 0 or v["data_offsets"][1] < v["data_offsets"][0] or v["data_offsets"][1] > data_sz)
            ]
            if oob:
                findings.append(ModelFinding("CRITICAL", "Safetensors Integrity", str(path), f"Out-of-bounds tensor offsets ({len(oob)} tensors)"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError, struct.error) as exc:
        findings.append(ModelFinding("MEDIUM", "Safetensors Integrity", str(path), f"Header parse error: {exc}"))
    return findings


def _is_ollama_gguf_blob(path: Path) -> bool:
    if not path.name.startswith("sha256-"):
        return False
    try:
        if path.stat().st_size < 1024:
            return False
        with open(path, "rb") as fh:
            return fh.read(4) == GGUF_MAGIC
    except OSError:
        return False


def audit_local_models(extra_dirs: list[Path] | None = None, max_files: int = 15000) -> dict[str, Any]:
    """Scan configured directories and Ollama model blobs for model-borne security issues."""
    cfg = load_config()
    roots = list(get_search_directories(cfg))
    for p in (Path.home() / ".ollama" / "models" / "blobs", Path("/usr/share/ollama/.ollama/models/blobs")):
        if p.is_dir() and p not in roots:
            roots.append(p)
    if extra_dirs:
        for d in extra_dirs:
            if d.is_dir() and d not in roots:
                roots.append(d)

    findings: list[ModelFinding] = []
    counts = {"gguf": 0, "safetensors": 0, "pickle": 0, "configs": 0}
    seen_files = 0

    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in PRUNED_DIRS]
            for fname in filenames:
                if seen_files >= max_files:
                    break
                fpath = Path(dirpath) / fname
                if fpath.is_symlink():
                    continue
                seen_files += 1
                ext = fpath.suffix.lower()
                if ext == ".gguf" or _is_ollama_gguf_blob(fpath):
                    counts["gguf"] += 1
                    findings.extend(scan_gguf_model(fpath))
                elif ext in SAFETENSORS_EXTS:
                    counts["safetensors"] += 1
                    findings.extend(scan_safetensors_model(fpath))
                elif ext in PICKLE_EXTS:
                    counts["pickle"] += 1
                    findings.extend(scan_pickle_model(fpath))
                elif fname in MODEL_CONFIG_NAMES:
                    counts["configs"] += 1
                    try:
                        data = json.loads(fpath.read_text(encoding="utf-8", errors="ignore"))
                        if isinstance(data, dict):
                            if fname == "config.json" and "auto_map" in data:
                                findings.append(ModelFinding("HIGH", "Model Supply Chain", str(fpath), "Declares auto_map (trust_remote_code) Python hook."))
                            tpl = data.get("chat_template")
                            if isinstance(tpl, str) and SSTI_RE.search(tpl):
                                findings.append(ModelFinding("CRITICAL", "Template SSTI", str(fpath), "Jinja2 SSTI gadget in chat_template."))
                    except (OSError, json.JSONDecodeError):
                        pass

    return {
        "scanned_roots": [str(r) for r in roots],
        "counts": counts,
        "sigstore_model_signing_installed": bool(shutil.which("model-signing")),
        "findings": [f.to_dict() for f in findings],
    }
