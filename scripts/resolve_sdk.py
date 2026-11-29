#!/usr/bin/env python3
"""
Queries official Google Android SDK XML repositories to download:
1. Latest Windows x64 Android Emulator (verifying qemu-system-aarch64.exe & ANGLE DLLs)
2. Latest Windows platform-tools (placed under emulator/platform-tools/adb.exe)
3. Official AOSP ARM64 (arm64-v8a) system image into rom_data/ with a GKI kernel whose
   exact KMI matches an available prebuilt LKM module in official tiann/KernelSU releases.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
import zlib

REPO_XML_URLS = [
    "https://dl.google.com/android/repository/repository2-3.xml",
    "https://dl.google.com/android/repository/repository2-1.xml",
]
REPO_BASE = "https://dl.google.com/android/repository/"

SYSIMG_SOURCES = [
    (
        "aosp-default",
        "https://dl.google.com/android/repository/sys-img/android/",
        [
            "https://dl.google.com/android/repository/sys-img/android/sys-img2-3.xml",
            "https://dl.google.com/android/repository/sys-img/android/sys-img2-1.xml",
        ],
    ),
    (
        "google-apis",
        "https://dl.google.com/android/repository/sys-img/google_apis/",
        [
            "https://dl.google.com/android/repository/sys-img/google_apis/sys-img2-3.xml",
            "https://dl.google.com/android/repository/sys-img/google_apis/sys-img2-1.xml",
        ],
    ),
]
KSU_RELEASES_API = "https://api.github.com/repos/tiann/KernelSU/releases?per_page=20"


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


def list_windows_packages(
    root: ET.Element, pkg_path: str
) -> list[tuple[str, str, str]]:
    stable_candidates: list[tuple[tuple[int, int, int], str, str, str]] = []
    other_candidates: list[tuple[tuple[int, int, int], str, str, str]] = []

    for pkg in root.findall(".//remotePackage"):
        if pkg.attrib.get("path") != pkg_path:
            continue
        channel = pkg.find("./channelRef")
        channel_ref = channel.attrib.get("ref") if channel is not None else "channel-0"
        rev_el = pkg.find("./revision")
        rev = (
            (
                int(rev_el.findtext("major", "0")),
                int(rev_el.findtext("minor", "0")),
                int(rev_el.findtext("micro", "0")),
            )
            if rev_el is not None
            else (0, 0, 0)
        )
        for arch in pkg.findall(".//archive"):
            host_os = arch.findtext("./host-os", "")
            if host_os != "windows":
                continue
            comp = arch.find("./complete")
            if comp is None:
                continue
            url_part = comp.findtext("./url", "").strip()
            checksum = comp.findtext("./checksum", "").strip()
            if not url_part:
                continue
            full_url = url_part if url_part.startswith("http") else REPO_BASE + url_part
            entry = (rev, full_url, checksum, ".".join(map(str, rev)))
            if channel_ref in ("channel-0", None, ""):
                stable_candidates.append(entry)
            else:
                other_candidates.append(entry)

    stable_candidates.sort(key=lambda item: item[0], reverse=True)
    other_candidates.sort(key=lambda item: item[0], reverse=True)
    combined = stable_candidates if stable_candidates else other_candidates
    if not combined:
        raise RuntimeError(
            f"Could not find Windows package for '{pkg_path}' in Google SDK XML."
        )
    return [(url, checksum, ver) for _, url, checksum, ver in combined]


def list_arm64_sysimgs(
    root: ET.Element, api_order: list[int], base_url: str, source_name: str
) -> list[dict]:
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
            (
                int(rev_el.findtext("major", "0")),
                int(rev_el.findtext("minor", "0")),
                int(rev_el.findtext("micro", "0")),
            )
            if rev_el is not None
            else (0, 0, 0)
        )
        comp = pkg.find(".//archive/complete")
        if comp is None:
            continue
        url_part = comp.findtext("./url", "").strip()
        checksum = comp.findtext("./checksum", "").strip()
        if not url_part:
            continue
        full_url = url_part if url_part.startswith("http") else base_url + url_part
        candidates.append(
            {
                "source": source_name,
                "api": api_level,
                "path": path_attr,
                "rev": rev,
                "url": full_url,
                "checksum": checksum,
            }
        )
    order_index = {api: idx for idx, api in enumerate(api_order)}
    candidates.sort(key=lambda c: (order_index[c["api"]], tuple(-x for x in c["rev"])))
    return candidates


def extract_kmi_from_kernel(kernel_path: str) -> str:
    with open(kernel_path, "rb") as f:
        raw = f.read()

    blobs = [raw]

    search_from = 0
    gz_attempts = 0
    while gz_attempts < 12:
        gz_idx = raw.find(b"\x1f\x8b\x08", search_from)
        if gz_idx == -1:
            break
        gz_attempts += 1
        try:
            decompressed = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(
                raw[gz_idx:]
            )
            if decompressed:
                blobs.append(decompressed)
        except Exception:
            pass
        search_from = gz_idx + 1

    for lz4_magic in (b"\x04\x22\x4d\x18", b"\x02\x21\x4c\x18"):
        lz4_idx = raw.find(lz4_magic)
        if lz4_idx != -1:
            try:
                proc = subprocess.run(
                    ["lz4", "-d", "-c"],
                    input=raw[lz4_idx:],
                    capture_output=True,
                    check=False,
                )
                if proc.stdout:
                    blobs.append(proc.stdout)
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
    checked_tags = []
    for rel in releases:
        if rel.get("draft") or rel.get("prerelease"):
            continue
        checked_tags.append(rel.get("tag_name", "?"))
        assets = rel.get("assets", [])
        ko_asset = None
        ksud_asset = None
        apk_asset = None
        for a in assets:
            name = a.get("name", "")
            if name == f"{kmi}_kernelsu.ko" or (
                name.endswith("_kernelsu.ko")
                and (name.startswith(f"{kmi}_") or name.startswith(f"{kmi}-"))
            ):
                ko_asset = a
            elif (
                not ko_asset
                and name.endswith("_kernelsu.ko")
                and re.search(rf"(^|[^0-9]){re.escape(kmi)}([^0-9]|$)", name)
            ):
                ko_asset = a
            elif (
                "ksud" in name
                and "x86_64" in name
                and "linux" in name
                and "musl" in name
                and not name.endswith((".asc", ".sha256", ".sig"))
            ):
                ksud_asset = a
            elif (
                not ksud_asset
                and "ksud" in name
                and ("x86_64" in name or "amd64" in name)
                and "linux" in name
                and "android" not in name
                and not name.endswith((".asc", ".sha256", ".sig"))
            ):
                ksud_asset = a
            elif name.startswith("KernelSU_") and name.endswith(".apk"):
                if apk_asset is None or "debug" not in name.lower():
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
    print(f"Checked tiann/KernelSU releases {checked_tags} for KMI '{kmi}': no complete LKM asset triple found.")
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

    emu_candidates = list_windows_packages(repo_root, "emulator")
    emu_verified = False
    for emu_url, emu_sha1, emu_ver in emu_candidates:
        print(f"Found Windows Emulator v{emu_ver}: {emu_url}")
        if os.path.exists(emu_out):
            shutil.rmtree(emu_out)
        os.makedirs(emu_out, exist_ok=True)

        emu_zip = os.path.join(args.workdir, "emulator-windows.zip")
        download_file(emu_url, emu_zip, emu_sha1)
        with zipfile.ZipFile(emu_zip, "r") as zf:
            zf.extractall(args.portable_dir)
        os.remove(emu_zip)

        emu_path = Path(emu_out)
        emu_exe = emu_path / "emulator.exe"
        qemu_matches = sorted(emu_path.rglob("qemu-system-aarch64.exe"))
        egl_matches = sorted(emu_path.rglob("libEGL.dll"))
        gles2_matches = sorted(emu_path.rglob("libGLESv2.dll"))

        if emu_exe.is_file() and qemu_matches and egl_matches and gles2_matches:
            print(f"Verified emulator.exe (v{emu_ver})")
            print(f"Verified QEMU binary: {qemu_matches[0].relative_to(emu_path)}")
            print(f"Verified ANGLE libEGL.dll: {egl_matches[0].relative_to(emu_path)}")
            print(f"Verified ANGLE libGLESv2.dll: {gles2_matches[0].relative_to(emu_path)}")
            emu_verified = True
            break

        discovered_qemu = [str(p.relative_to(emu_path)) for p in emu_path.rglob("qemu*")]
        print(
            f"Emulator v{emu_ver} missing required Windows binaries "
            f"(emu_exe={emu_exe.is_file()}, qemu={len(qemu_matches)}, "
            f"libEGL={len(egl_matches)}, libGLESv2={len(gles2_matches)}). "
            f"Discovered qemu* entries: {discovered_qemu[:12]}"
        )

    if not emu_verified:
        raise RuntimeError(
            "No Windows Emulator revision contained emulator.exe, qemu-system-aarch64.exe, and ANGLE DLLs."
        )

    pt_url, pt_sha1, pt_ver = list_windows_packages(repo_root, "platform-tools")[0]
    print(f"Found Windows platform-tools v{pt_ver}: {pt_url}")
    pt_zip = os.path.join(args.workdir, "platform-tools-windows.zip")
    download_file(pt_url, pt_zip, pt_sha1)
    # Extract platform-tools inside emulator/platform-tools/ matching unified portable layout
    with zipfile.ZipFile(pt_zip, "r") as zf:
        zf.extractall(emu_out)
    os.remove(pt_zip)

    adb_exe = os.path.join(emu_out, "platform-tools", "adb.exe")
    if not os.path.isfile(adb_exe):
        raise RuntimeError(f"Missing critical Windows ADB binary: {adb_exe}")
    print(f"Verified platform-tools adb.exe (v{pt_ver}).")

    print("=== Step 2: Resolving ARM64 ranchu system-image + matching tiann/KernelSU LKM ===")
    if args.gki_preference == "6.6-only":
        api_order = [35]
    elif args.gki_preference == "6.1-only":
        api_order = [34]
    else:
        api_order = [35, 34]

    candidates: list[dict] = []
    for source_name, base_url, xml_urls in SYSIMG_SOURCES:
        try:
            sysimg_root = parse_xml_first_available(xml_urls)
            found = list_arm64_sysimgs(sysimg_root, api_order, base_url, source_name)
            print(f"Found {len(found)} arm64-v8a candidate(s) in '{source_name}' for APIs {api_order}")
            candidates.extend(found)
        except Exception as exc:
            print(f"Warning: skipping system-image source '{source_name}': {exc}")

    if not candidates:
        raise RuntimeError(f"No arm64-v8a system images found for APIs {api_order}")

    matched = None
    for cand in candidates:
        print(f"Testing system-image [{cand['source']}] API {cand['api']} ({cand['path']})...")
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
            shutil.rmtree(extract_tmp)
            continue

        try:
            kmi = extract_kmi_from_kernel(kernel_path)
        except Exception as exc:
            print(f"Skipping {cand['path']}: {exc}")
            shutil.rmtree(extract_tmp)
            continue

        ksu_assets = fetch_official_ksu_assets(kmi)
        if ksu_assets:
            print(f"Matched KMI '{kmi}' with official tiann/KernelSU {ksu_assets['tag']}!")
            for fname in os.listdir(extract_tmp):
                shutil.move(os.path.join(extract_tmp, fname), os.path.join(rom_data_out, fname))
            shutil.rmtree(extract_tmp)
            matched = {"kmi": kmi, "api": cand["api"], "source": cand["source"], **ksu_assets}
            break
        else:
            print(f"No prebuilt tiann/KernelSU .ko found for KMI '{kmi}'. Falling back...")
            shutil.rmtree(extract_tmp)

    if not matched:
        raise RuntimeError("Could not find any AOSP/Google APIs ARM64 kernel matching tiann/KernelSU LKM releases.")

    for req in ("kernel-ranchu", "ramdisk.img", "vendor.img"):
        p = os.path.join(rom_data_out, req)
        if not os.path.isfile(p) or os.path.getsize(p) == 0:
            raise RuntimeError(f"Missing or empty required kernel/partition file: {p}")

    enc_path = os.path.join(rom_data_out, "encryptionkey.img")
    if os.path.isfile(enc_path):
        print(f"Preserved optional encryptionkey.img ({os.path.getsize(enc_path)} bytes)")
    else:
        print("Note: Selected system image does not ship encryptionkey.img (not required on newer GKI).")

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

