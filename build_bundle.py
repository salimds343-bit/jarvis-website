import os
import zipfile

DL_DIR = "/app/downloads"
BUNDLE = os.path.join(DL_DIR, "Jarvis-Setup-All-x64.zip")
PARTS = [
    "Jarvis-Setup-x64.exe",
    "Jarvis-Updater-x64.exe",
    "Jarvis-Setup-Linux-x64.tar.gz",
    "README_SETUP.txt",
]
REQUIRED = [
    "Jarvis-Setup-x64.exe",
    "Jarvis-Updater-x64.exe",
    "Jarvis-Android-v8.0.apk",
    "Jarvis-Setup-Linux-x64.tar.gz",
    "Jarvis-Setup-All-x64.zip",
]

os.makedirs(DL_DIR, exist_ok=True)
if not os.path.isfile(BUNDLE):
    with zipfile.ZipFile(BUNDLE, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name in PARTS:
            p = os.path.join(DL_DIR, name)
            if os.path.isfile(p):
                zf.write(p, name)

missing = [f for f in REQUIRED if not os.path.isfile(os.path.join(DL_DIR, f)) or os.path.getsize(os.path.join(DL_DIR, f)) < 1_000_000]
assert not missing, f"Missing or corrupt downloads: {missing}"
for f in REQUIRED:
    print(f"Download OK: {f} ({os.path.getsize(os.path.join(DL_DIR, f)):,} bytes)")
