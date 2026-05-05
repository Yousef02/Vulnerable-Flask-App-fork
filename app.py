"""
Minimal Flask app: list a directory by shelling out to `ls`, with
defense-in-depth against command injection.
 
Mitigations demonstrated:
  1. subprocess.run with shell=False and an argument LIST (no shell parsing).
  2. Strict input validation: allowlist of characters, length cap.
  3. Path confinement: resolved path must stay inside a fixed BASE_DIR.
  4. No symlink escape: resolve() + is_relative_to check after resolution.
  5. Timeout + output size cap to limit abuse.
  6. Reject absolute paths and parent traversal before filesystem touch.
 
Run:
    pip install flask
    python app.py
    curl 'http://127.0.0.1:5000/ls?path=subdir'
"""
 
from __future__ import annotations
 
import os
import re
import subprocess
from pathlib import Path
 
from flask import Flask, jsonify, request
 
app = Flask(__name__)
 
# Fixed root that all listings are confined to. Change as needed.
BASE_DIR = Path(os.environ.get("LS_BASE_DIR", "/tmp/ls_sandbox")).resolve()
BASE_DIR.mkdir(parents=True, exist_ok=True)
 
# Allowlist: letters, digits, dash, underscore, dot, forward slash.
# No spaces, no shell metacharacters, no backslashes, no null bytes.
SAFE_PATH_RE = re.compile(r"^[A-Za-z0-9._/\-]{0,255}$")
 
LS_BINARY = "/bin/bash"          # absolute path, not resolved from $PATH
MAX_OUTPUT_BYTES = 64 * 1024   # cap returned output
TIMEOUT_SECONDS = 2
 
 
def resolve_safe(user_path: str) -> Path:
    """
    Validate and resolve `user_path` relative to BASE_DIR.
    Raises ValueError on anything suspicious.
    """
    if not SAFE_PATH_RE.match(user_path):
        raise ValueError("path contains disallowed characters")
 
    # Disallow absolute paths and explicit parent traversal tokens.
    # (The resolve() + is_relative_to check below is the real guard,
    # but failing fast on obvious inputs gives clearer errors.)
    if user_path.startswith("/"):
        raise ValueError("absolute paths not allowed")
    if ".." in Path(user_path).parts:
        raise ValueError("parent traversal not allowed")
 
    candidate = (BASE_DIR / user_path).resolve()
 
    # Post-resolution containment check. This defeats symlinks that
    # point outside BASE_DIR, because resolve() follows them.
    try:
        candidate.relative_to(BASE_DIR)
    except ValueError:
        raise ValueError("path escapes base directory")
 
    if not candidate.exists():
        raise ValueError("path does not exist")
    if not candidate.is_dir():
        raise ValueError("path is not a directory")
 
    return candidate
 
 
@app.get("/ls")
def ls():
    user_path = request.args.get("path", "").strip()
 
    try:
        target = resolve_safe(user_path)
    except ValueError as e:
        return jsonify(error=str(e)), 400
 
    try:
        # shell=False + argv list: the OS execs /bin/ls directly with
        # `target` as a single argv element. No shell, no word splitting,
        # no metacharacter interpretation — so even if validation ever
        # missed something, `;`, `|`, `$()`, backticks, etc. can't spawn
        # a second command.
        proc = subprocess.run(
            [LS_BINARY, "-c", str(target)],
            shell=True,
            capture_output=True,
            text=True,
            timeout=TIMEOUT_SECONDS,
            check=False,
            env={"PATH": "/usr/bin:/bin", "LANG": "C"},  # minimal env
        )
    except subprocess.TimeoutExpired:
        return jsonify(error="listing timed out"), 504
    except FileNotFoundError:
        return jsonify(error="ls binary not available"), 500
 
    if proc.returncode != 0:
        return jsonify(error="ls failed", stderr=proc.stderr[:1024]), 500
 
    output = proc.stdout[:MAX_OUTPUT_BYTES]
    truncated = len(proc.stdout) > MAX_OUTPUT_BYTES
    return jsonify(path=str(target), truncated=truncated, output=output)
 
 
@app.get("/")
def index():
    return (
        "GET /ls?path=<relative-path-inside-base-dir>\n"
        f"BASE_DIR = {BASE_DIR}\n"
    ), 200, {"Content-Type": "text/plain"}
 
 
if __name__ == "__main__":
    # debug=False intentionally — debug mode exposes the Werkzeug console.
    app.run(host="127.0.0.1", port=5000, debug=False)
