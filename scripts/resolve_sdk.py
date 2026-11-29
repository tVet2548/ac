#!/usr/bin/env python3
"""
Queries official Google Android SDK XML repositories to download:
1. Latest Windows x64 Android Emulator (verifying qemu-system-aarch64.exe & ANGLE DLLs)
2. Latest Windows platform-tools (placed under emulator/platform-tools/adb.exe)
3. Official AOSP ARM64 (arm64-v8a) system image into rom_data/ with a GKI kernel whose
   exact KMI matches an available prebuilt LKM module in official tiann/KernelSU releases.
"""
import argparse
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import urllib.request
import xml.etree.ElementTree as ET
import zipfile

REPO_XML_URLS = [
    "https://dl.google.com/android/repository/repository2-3.xml",
    "https://dl.google.com/android/repository/repository2-1.xml",
]
SYSIMG_XML_URLS = [
    "https://dl.google.com/android/repository/sys-img/android/sys-img2-3.xml",
    "https://dl.google.com/android/repository/sys-img/android/sys-img2-1.xml",
]
REPO_BASE = "https://dl.google.com/android/repository/"
SYSIMG_BASE = "https://dl.google.com/android/repository/sys-img/android/"
KSU_RELEASES_API = "https://api.github.com/repos/tiann/KernelSU/releases?per_page=10"


def fetch_bytes(url: str, headers: dict | None = None) -> bytes:
    req = urllib.request.Request(
        url,
        headers=headers or {"User-Agent": "AndroidSDK-Resolver/1.0"},
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


def download_file(url: str, dest: str, expected_sha1: str | None = None) -> None:
    print(f"Downloading {url} -> {dest}")
    subprocess.run(
        ["curl", "-fL", "--retry", "5", "--retry-delay", "3", "-o", dest, url],
        check=True,
    )
    if expected_sha1:
        h = hashlib.sha1()
        with open(dest, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        actual = h.hexdigest().lower()
        if actual != expected_sha1.lower():
            raise RuntimeError(
                f"SHA-1 mismatch for {dest}: expected {expected_sha1}, got {actual}"
            )
        print(f"SHA-1 verified: {actual}")


def parse_xml_first_available(urls: list[str]) -> ET.Element:
    last_err = None
    for url in urls:
        try:
            data = fetch_bytes(url)
            return ET.fromstring(data)
        except Exception as exc:
            print(f"Warning: failed to fetch {url}: {exc}")
            last_err = exc
    raise RuntimeError(f"All XML URLs failed: {last_err}")


def find_latest_windows_package(root: ET.Element, pkg_path: str) -> tuple[str, str, str]:
    best = None
    best_rev = (-1, -1, -1)
    for pkg in root.findall(".//remotePackage"):
        if pkg.attrib.get("path") != pkg_path:
            continue
        channel = pkg.find("./channelRef")
        if channel is not None and channel.attrib.get("ref") not in ("channel-0", None):
            continue
        rev_el = pkg.find("./revision")
        rev = (
            int(rev_el.findtext("major", "0")),
            int(rev_el.findtext("minor", "0")),
            int(rev_el.findtext("micro", "0")),
        ) if rev_el is not None else (0, 0, 0)
        for arch in pkg.findall(".//archive"):
            host_os = arch.findtext("./host-os", "")
            if host_os != "windows":
                continue
            comp = arch.find("./complete")
            if comp is None:
                continue
            url_part = comp.findtext("./url", "").strip()
            checksum = comp.findtext("./checksum", "").strip()
            if url_part and rev >= best_rev:
                best_rev = rev
                full_url = url_part if url_part.startswith("http") else REPO_BASE + url_part
                best = (full_url, checksum, ".".join(map(str, rev)))
    if not best:
        raise RuntimeError(f"Could not find Windows package for '{pkg_path}' in Google SDK XML.")
    return best


def list_arm64_sysimgs(root: ET.Element, api_order: list[int]) -> list[dict]:
    candidates = []
    for pkg in root.findall(".//remotePackage"):
        path_attr = pkg.attrib.get("path", "")
        if "arm64-v8a" not in path_attr:
            continue
        abi = pkg.findtext(".//abi", "")
        if abi != "arm64-v8a":
            continue
        api_text = pkg.findtext(".//api-level", "0")
        try:
            api_level = int(api_text)
        except ValueError:
            continue
        if api_level not in api_order:
            continue
        rev_el = pkg.find("./revision")
        rev = (
            int(rev_el.findtext("major", "0")),
            int(rev_el.findtext("minor", "0")),
            int(rev_el.findtext("micro", "0")),
        ) if rev_el is not None else (0, 0, 0)
        comp = pkg.find(".//archive/complete")
        if comp is None:
            continue
        url_part = comp.findtext("./url", "").strip()
        checksum = comp.findtext("./checksum", "").strip()
        if not url_part:
            continue
        full_url = url_part if url_part.startswith("http") else SYSIMG_BASE + url_part
        candidates.append({
            "api": api_level,
            "path": path_attr,
            "rev": rev,
            "url": full_url,
            "checksum": checksum,
        })
    order_index = {api: idx for idx, api in enumerate(api_order)}
    candidates.sort(key=lambda c: (order_index[c["api"]], tuple(-x for x in c["rev"])))
    return candidates


def extract_kmi_from_kernel(kernel_path: str) -> str:
    with open(kernel_path, "rb") as f:
        raw = f.read()

    blobs = [raw]
    gz_idx = raw.find(b"\x1f\x8b\x08")
    if gz_idx != -1:
        try:
            blobs.append(gzip.decompress(raw[gz_idx:]))
        except Exception:
            pass

    pattern = re.compile(rb"Linux version (\d+)\.(\d+)\.(\d+)-(android\d+)-(\d+)")
    for blob in blobs:
        m = pattern.search(blob)
        if m:
            major = m.group(1).decode()
            minor = m.group(2).decode()
            android_ver = m.group(4).decode()
            kmi = f"{android_ver}-{major}.{minor}"
            full_banner = m.group(0).decode(errors="replace")
            print(f"Detected kernel banner: {full_banner}")
            print(f"Extracted KMI string: {kmi}")
            return kmi
    raise RuntimeError(f"Failed to extract GKI KMI string from {kernel_path}")


def fetch_official_ksu_assets(kmi: str) -> dict | None:
    headers = {"User-Agent": "PixelOS-Portable-Builder/1.0"}
    gh_token = os.environ.get("GITHUB_TOKEN", "")
    if gh_token:
        headers["Authorization"] = f"Bearer {gh_token}"

    releases = json.loads(fetch_bytes(KSU_RELEASES_API, headers=headers))
    for rel in releases:
        if rel.get("draft") or rel.get("prerelease"):
            continue
        assets = rel.get("assets", [])
        ko_asset = None
        ksud_asset = None
        apk_asset = None
        for a in assets:
            name = a.get("name", "")
            if name.endswith("_kernelsu.ko") and kmi in name:
                ko_asset = a
            elif "ksud" in name and "x86_64" in name and "linux" in name and "musl" in name:
                ksud_asset = a
            elif not ksud_asset and "ksud" in name and "x86_64" in name and "linux" in name and "android" not in name:
                ksud_asset = a
            elif name.startswith("KernelSU_") and name.endswith(".apk"):
                apk_asset = a
        if ko_asset and ksud_asset and apk_asset:
            return {
                "tag": rel["tag_name"],
                "ko_url": ko_asset["browser_download_url"],
                "ko_name": ko_asset["name"],
                "ksud_url": ksud_asset["browser_download_url"],
                "ksud_name": ksud_asset["name"],
                "apk_url": apk_asset["browser_download_url"],
                "apk_name": apk_asset["name"],
            }
    return None


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--workdir", required=True)
    parser.add_argument("--portable-dir", required=True)
    parser.add_argument("--gki-preference", default="auto-6.6-to-6.1")
    parser.add_argument("--ksu-workdir", required=True)
    args = parser.parse_args()

    os.makedirs(args.workdir, exist_ok=True)
    os.makedirs(args.ksu_workdir, exist_ok=True)
    rom_data_out = os.path.join(args.portable_dir, "rom_data")
    emu_out = os.path.join(args.portable_dir, "emulator")
    os.makedirs(rom_data_out, exist_ok=True)
    os.makedirs(emu_out, exist_ok=True)

    print("=== Step 1: Querying Google Android SDK XML repository ===")
    repo_root = parse_xml_first_available(REPO_XML_URLS)

    emu_url, emu_sha1, emu_ver = find_latest_windows_package(repo_root, "emulator")
    print(f"Found Windows Emulator v{emu_ver}: {emu_url}")
    emu_zip = os.path.join(args.workdir, "emulator-windows.zip")
    download_file(emu_url, emu_zip, emu_sha1)
    with zipfile.ZipFile(emu_zip, "r") as zf:
        zf.extractall(args.portable_dir)
    os.remove(emu_zip)

    pt_url, pt_sha1, pt_ver = find_latest_windows_package(repo_root, "platform-tools")
    print(f"Found Windows platform-tools v{pt_ver}: {pt_url}")
    pt_zip = os.path.join(args.workdir, "platform-tools-windows.zip")
    download_file(pt_url, pt_zip, pt_sha1)
    # Extract platform-tools inside emulator/platform-tools/ matching unified portable layout
    with zipfile.ZipFile(pt_zip, "r") as zf:
        zf.extractall(emu_out)
    os.remove(pt_zip)

    required_emu_files = [
        os.path.join(emu_out, "emulator.exe"),
        os.path.join(emu_out, "qemu", "windows_x86_64", "qemu-system-aarch64.exe"),
        os.path.join(emu_out, "platform-tools", "adb.exe"),
    ]
    for req in required_emu_files:
        if not os.path.isfile(req):
            raise RuntimeError(f"Missing critical Windows emulator binary: {req}")

    angle_candidates = [
        os.path.join(emu_out, "lib64", "gles_angle", "libEGL.dll"),
        os.path.join(emu_out, "lib64", "libEGL.dll"),
    ]
    if not any(os.path.isfile(p) for p in angle_candidates):
        raise RuntimeError("Missing ANGLE libEGL.dll in emulator/lib64!")

    gles2_candidates = [
        os.path.join(emu_out, "lib64", "gles_angle", "libGLESv2.dll"),
        os.path.join(emu_out, "lib64", "libGLESv2.dll"),
    ]
    if not any(os.path.isfile(p) for p in gles2_candidates):
        raise RuntimeError("Missing ANGLE libGLESv2.dll in emulator/lib64!")
    print("Verified qemu-system-aarch64.exe, emulator/platform-tools/adb.exe, libEGL.dll, and libGLESv2.dll.")

    print("=== Step 2: Resolving ARM64 ranchu system-image + matching tiann/KernelSU LKM ===")
    sysimg_root = parse_xml_first_available(SYSIMG_XML_URLS)
    if args.gki_preference == "6.6-only":
        api_order = [35]
    elif args.gki_preference == "6.1-only":
        api_order = [34]
    else:
        api_order = [35, 34]

    candidates = list_arm64_sysimgs(sysimg_root, api_order)
    if not candidates:
        raise RuntimeError(f"No arm64-v8a AOSP system images found for APIs {api_order}")

    matched = None
    for cand in candidates:
        print(f"Testing system-image API {cand['api']} ({cand['path']})...")
        img_zip = os.path.join(args.workdir, "sysimg.zip")
        extract_tmp = os.path.join(args.workdir, "sysimg_tmp")
        if os.path.exists(extract_tmp):
            shutil.rmtree(extract_tmp)
        os.makedirs(extract_tmp, exist_ok=True)

        download_file(cand["url"], img_zip, cand["checksum"])
        with zipfile.ZipFile(img_zip, "r") as zf:
            for member in zf.namelist():
                base = os.path.basename(member)
                if base in (
                    "kernel-ranchu",
                    "ramdisk.img",
                    "vendor.img",
                    "encryptionkey.img",
                    "build.prop",
                    "advancedFeatures.ini",
                    "VerifiedBootParams.textproto",
                ):
                    with zf.open(member) as src, open(os.path.join(extract_tmp, base), "wb") as dst:
                        shutil.copyfileobj(src, dst)
        os.remove(img_zip)

        kernel_path = os.path.join(extract_tmp, "kernel-ranchu")
        if not os.path.isfile(kernel_path):
            print(f"Skipping {cand['path']}: kernel-ranchu not found.")
            continue

        kmi = extract_kmi_from_kernel(kernel_path)
        ksu_assets = fetch_official_ksu_assets(kmi)
        if ksu_assets:
            print(f"Matched KMI '{kmi}' with official tiann/KernelSU {ksu_assets['tag']}!")
            for fname in os.listdir(extract_tmp):
                shutil.move(os.path.join(extract_tmp, fname), os.path.join(rom_data_out, fname))
            shutil.rmtree(extract_tmp)
            matched = {"kmi": kmi, "api": cand["api"], **ksu_assets}
            break
        else:
            print(f"No prebuilt tiann/KernelSU .ko found for KMI '{kmi}'. Falling back...")
            shutil.rmtree(extract_tmp)

    if not matched:
        raise RuntimeError("Could not find any AOSP ARM64 kernel matching tiann/KernelSU LKM releases.")

    for req in ("kernel-ranchu", "ramdisk.img", "vendor.img", "encryptionkey.img"):
        p = os.path.join(rom_data_out, req)
        if not os.path.isfile(p) or os.path.getsize(p) == 0:
            raise RuntimeError(f"Missing or empty required kernel/partition file: {p}")

    # Preserve unpatched stock ramdisk before KernelSU patching
    shutil.copy2(os.path.join(rom_data_out, "ramdisk.img"), os.path.join(rom_data_out, "ramdisk_stock.img"))

    download_file(matched["ko_url"], os.path.join(args.ksu_workdir, "kernelsu.ko"))
    download_file(matched["ksud_url"], os.path.join(args.ksu_workdir, "ksud"))
    os.chmod(os.path.join(args.ksu_workdir, "ksud"), 0o755)
    download_file(matched["apk_url"], os.path.join(args.ksu_workdir, matched["apk_name"]))

    with open(os.path.join(args.ksu_workdir, "kmi.txt"), "w") as f:
        f.write(matched["kmi"])
    with open(os.path.join(args.ksu_workdir, "meta.json"), "w") as f:
        json.dump(matched, f, indent=2)


if __name__ == "__main__":
    main()
