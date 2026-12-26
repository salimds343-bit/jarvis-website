import glob
import os
import zipfile

DL_DIR = "/app/downloads"
BUNDLE = os.path.join(DL_DIR, "Jarvis-Setup-All-x64.zip")
SPLIT_TARGETS = [
    "Jarvis-Setup-x64.exe",
    "Jarvis-Updater-x64.exe",
    "Jarvis-Setup-macOS.tar.gz",
    "Jarvis-Android-v8.0.apk",
    "vosk-engine-ru.zip",
]
PARTS = [
    "Jarvis-Setup-x64.exe",
    "Jarvis-Updater-x64.exe",
    "Jarvis-Setup-macOS.tar.gz",
    "Jarvis-Setup-Linux-x64.tar.gz",
    "README_SETUP.txt",
]
REQUIRED = [
    "Jarvis-Setup-x64.exe",
    "Jarvis-Updater-x64.exe",
    "Jarvis-Setup-macOS.tar.gz",
    "Jarvis-Android-v8.0.apk",
    "Jarvis-Setup-Linux-x64.tar.gz",
    "Jarvis-Setup-All-x64.zip",
    "vosk-engine-ru.zip",
]

os.makedirs(DL_DIR, exist_ok=True)

# 1. Reassemble any chunked installer binaries (*.part0, *.part1, ...) into exact original files
for name in SPLIT_TARGETS:
    chunks = sorted(glob.glob(os.path.join(DL_DIR, f"{name}.part*")))
    if chunks:
        dst = os.path.join(DL_DIR, name)
        with open(dst, "wb") as out:
            for ch in chunks:
                with open(ch, "rb") as f:
                    while True:
                        buf = f.read(1024 * 1024)
                        if not buf:
                            break
                        out.write(buf)
                os.remove(ch)
        print(f"Reassembled {name} from {len(chunks)} chunks -> {os.path.getsize(dst):,} bytes")

# 2. Build combined All-x64 ZIP bundle if not already present
if not os.path.isfile(BUNDLE):
    with zipfile.ZipFile(BUNDLE, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name in PARTS:
            p = os.path.join(DL_DIR, name)
            if os.path.isfile(p):
                zf.write(p, name)

missing = [
    f for f in REQUIRED
    if not os.path.isfile(os.path.join(DL_DIR, f)) or os.path.getsize(os.path.join(DL_DIR, f)) < 1_000_000
]
assert not missing, f"Missing or corrupt downloads: {missing}"
for f in REQUIRED:
    print(f"Download OK: {f} ({os.path.getsize(os.path.join(DL_DIR, f)):,} bytes)")
