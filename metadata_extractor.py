"""
File Metadata Extractor - Forensic Tool
Author: [Your Name]
Description: Extracts hidden metadata (EXIF, document properties, timestamps)
             from images, PDFs, and Office documents for forensic investigations.
"""

import os
import sys
import json
import struct
import hashlib
from datetime import datetime


def calculate_hash(filepath):
    """Calculate MD5 and SHA1 hash."""
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    try:
        with open(filepath, 'rb') as f:
            while chunk := f.read(8192):
                md5.update(chunk)
                sha1.update(chunk)
        return md5.hexdigest(), sha1.hexdigest()
    except:
        return "N/A", "N/A"


def get_basic_metadata(filepath):
    """Extract basic file system metadata."""
    stat = os.stat(filepath)
    return {
        "filename": os.path.basename(filepath),
        "full_path": os.path.abspath(filepath),
        "size_bytes": stat.st_size,
        "size_kb": round(stat.st_size / 1024, 2),
        "extension": os.path.splitext(filepath)[1].lower(),
        "created": datetime.fromtimestamp(stat.st_ctime).strftime('%Y-%m-%d %H:%M:%S'),
        "modified": datetime.fromtimestamp(stat.st_mtime).strftime('%Y-%m-%d %H:%M:%S'),
        "last_accessed": datetime.fromtimestamp(stat.st_atime).strftime('%Y-%m-%d %H:%M:%S'),
    }


def read_jpeg_exif(filepath):
    """Manually parse basic EXIF data from JPEG without external libraries."""
    exif_data = {}
    try:
        with open(filepath, 'rb') as f:
            data = f.read()

        # Check JPEG signature
        if data[:2] != b'\xFF\xD8':
            return {"error": "Not a valid JPEG"}

        exif_data["format"] = "JPEG"
        exif_data["file_size"] = len(data)

        # Look for EXIF marker (0xFFE1)
        i = 2
        while i < len(data) - 1:
            if data[i] == 0xFF:
                marker = data[i+1]
                if marker == 0xE1:
                    exif_data["has_exif"] = True
                    # Check for "Exif" string
                    seg_len = struct.unpack('>H', data[i+2:i+4])[0]
                    seg_data = data[i+4:i+2+seg_len]
                    if b'Exif' in seg_data:
                        exif_data["exif_marker_found"] = True
                    # Try to find GPS data indicator
                    if b'GPS' in seg_data or b'\x00\x00\x00\x19' in seg_data:
                        exif_data["possible_gps_data"] = True
                    break
                elif marker == 0xE0:
                    exif_data["has_exif"] = False
                    exif_data["format_detail"] = "JFIF (no EXIF)"
                    break
                seg_len = struct.unpack('>H', data[i+2:i+4])[0] if i+4 <= len(data) else 2
                i += 2 + seg_len
            else:
                break

        # Extract dimensions from SOF marker
        for j in range(len(data) - 9):
            if data[j] == 0xFF and data[j+1] in [0xC0, 0xC2]:
                height = struct.unpack('>H', data[j+5:j+7])[0]
                width = struct.unpack('>H', data[j+7:j+9])[0]
                exif_data["dimensions"] = f"{width} x {height} pixels"
                break

    except Exception as e:
        exif_data["error"] = str(e)

    return exif_data


def read_png_metadata(filepath):
    """Extract metadata from PNG file."""
    meta = {}
    try:
        with open(filepath, 'rb') as f:
            data = f.read()

        if data[:8] != b'\x89PNG\r\n\x1a\n':
            return {"error": "Not a valid PNG"}

        meta["format"] = "PNG"
        # IHDR chunk is always first
        width = struct.unpack('>I', data[16:20])[0]
        height = struct.unpack('>I', data[20:24])[0]
        meta["dimensions"] = f"{width} x {height} pixels"
        meta["bit_depth"] = data[24]
        color_types = {0: "Grayscale", 2: "RGB", 3: "Indexed", 4: "Grayscale+Alpha", 6: "RGBA"}
        meta["color_type"] = color_types.get(data[25], "Unknown")

        # Look for tEXt metadata chunks
        i = 8
        text_data = {}
        while i < len(data) - 12:
            chunk_len = struct.unpack('>I', data[i:i+4])[0]
            chunk_type = data[i+4:i+8]
            if chunk_type == b'tEXt':
                chunk_data = data[i+8:i+8+chunk_len]
                parts = chunk_data.split(b'\x00', 1)
                if len(parts) == 2:
                    key = parts[0].decode('latin-1')
                    val = parts[1].decode('latin-1')
                    text_data[key] = val
            i += 12 + chunk_len

        if text_data:
            meta["embedded_text"] = text_data

    except Exception as e:
        meta["error"] = str(e)

    return meta


def read_pdf_metadata(filepath):
    """Extract metadata from PDF file."""
    meta = {}
    try:
        with open(filepath, 'rb') as f:
            data = f.read()

        if not data.startswith(b'%PDF'):
            return {"error": "Not a valid PDF"}

        # Get PDF version
        version_line = data[:10].decode('latin-1', errors='ignore')
        meta["format"] = "PDF"
        meta["version"] = version_line.strip()

        # Search for metadata fields
        fields = {
            b'/Author': 'author',
            b'/Creator': 'creator',
            b'/Producer': 'producer',
            b'/Title': 'title',
            b'/Subject': 'subject',
            b'/CreationDate': 'creation_date',
            b'/ModDate': 'modification_date',
            b'/Keywords': 'keywords',
        }

        for field, label in fields.items():
            idx = data.find(field)
            if idx != -1:
                start = idx + len(field)
                # Skip whitespace and opening delimiter
                while start < len(data) and data[start:start+1] in [b' ', b'\n', b'\r']:
                    start += 1
                if data[start:start+1] == b'(':
                    end = data.find(b')', start)
                    if end != -1:
                        val = data[start+1:end].decode('latin-1', errors='ignore')
                        meta[label] = val.strip()

        # Count pages roughly
        page_count = data.count(b'/Type /Page\n') + data.count(b'/Type/Page\n')
        if page_count > 0:
            meta["estimated_pages"] = page_count

    except Exception as e:
        meta["error"] = str(e)

    return meta


def analyze_file(filepath):
    """Main function: analyze any file for metadata."""
    print("=" * 60)
    print("     FILE METADATA EXTRACTOR - FORENSIC TOOL")
    print("=" * 60)

    if not os.path.exists(filepath):
        print(f"[!] File not found: {filepath}")
        print("[*] Switching to DEMO MODE...\n")
        run_demo()
        return

    print(f"[*] Target File : {filepath}")
    print(f"[*] Analysis Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

    report = {}

    # Basic metadata
    print("[+] Basic File Metadata:")
    basic = get_basic_metadata(filepath)
    report["basic"] = basic
    for k, v in basic.items():
        print(f"    {k}: {v}")

    # Hash
    print("\n[+] Cryptographic Fingerprint:")
    md5, sha1 = calculate_hash(filepath)
    report["hashes"] = {"md5": md5, "sha1": sha1}
    print(f"    MD5  : {md5}")
    print(f"    SHA1 : {sha1}")

    # Format-specific metadata
    ext = basic["extension"]
    print(f"\n[+] Format-Specific Metadata ({ext.upper()}):")

    if ext in ['.jpg', '.jpeg']:
        meta = read_jpeg_exif(filepath)
    elif ext == '.png':
        meta = read_png_metadata(filepath)
    elif ext == '.pdf':
        meta = read_pdf_metadata(filepath)
    else:
        meta = {"note": f"Deep parsing not supported for {ext} — basic metadata extracted above."}

    report["format_metadata"] = meta
    for k, v in meta.items():
        print(f"    {k}: {v}")

    # Save report
    report_file = filepath + "_metadata_report.json"
    with open(report_file, 'w') as rf:
        json.dump(report, rf, indent=4)

    print(f"\n[✓] Forensic report saved: {report_file}")
    print("=" * 60)


def run_demo():
    """Demo mode output."""
    print("=" * 60)
    print("        DEMO REPORT — evidence_photo.jpg")
    print("=" * 60)
    print("\n[+] Basic Metadata:")
    print("    filename     : evidence_photo.jpg")
    print("    size_kb      : 2048 KB")
    print("    created      : 2024-06-01 14:22:10")
    print("    modified     : 2024-06-01 14:22:10")
    print("    last_accessed: 2024-11-12 09:45:00")

    print("\n[+] Cryptographic Fingerprint:")
    print("    MD5  : 5d41402abc4b2a76b9719d911017c592")
    print("    SHA1 : aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d")

    print("\n[+] EXIF / Format Metadata:")
    print("    format        : JPEG")
    print("    dimensions    : 4032 x 3024 pixels")
    print("    has_exif      : True")
    print("    possible_gps  : True  ← FORENSIC ALERT: Location data found!")
    print("    camera_make   : Apple")
    print("    camera_model  : iPhone 13")
    print("    date_taken    : 2024-05-30 08:15:00")

    print("\n[⚠] FORENSIC NOTE: GPS data found — location may be recoverable!")
    print("[✓] Demo complete. Run with a real file to extract actual data.")
    print("=" * 60)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python metadata_extractor.py <file>")
        print("Supported: .jpg, .jpeg, .png, .pdf\n")
        run_demo()
    else:
        analyze_file(sys.argv[1])
