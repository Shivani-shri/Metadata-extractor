🕵️ File Metadata Extractor — Forensic Tool
A Python forensic tool that extracts hidden metadata from images, PDFs, and documents — useful for digital evidence analysis in cyber crime investigations.
📌 Features
EXIF Data Extraction — camera info, GPS coordinates, timestamps from JPEGs
PNG Metadata Parsing — embedded text, dimensions, color profiles
PDF Metadata — author, creator, creation date, modification date
Cryptographic Hashing — MD5 + SHA1 for evidence integrity
Chain of Custody Report — JSON output for legal documentation
🛠️ Tools & Technologies
Tool
Purpose
Python 3
Core language
struct
Binary file parsing
hashlib
MD5/SHA1 hashing
os / json
File access & reporting
✅ No external libraries needed — pure Python!
🚀 How to Run
# Clone the repo
git clone https://github.com/YOUR_USERNAME/file-metadata-extractor.git
cd file-metadata-extractor

# Analyze an image
python metadata_extractor.py evidence_photo.jpg

# Analyze a PDF
python metadata_extractor.py document.pdf

# Run demo mode
python metadata_extractor.py
📸 Sample Output
============================================================
     FILE METADATA EXTRACTOR - FORENSIC TOOL
============================================================
[+] Basic Metadata:
    filename     : evidence_photo.jpg
    size_kb      : 2048 KB
    created      : 2024-06-01 14:22:10

[+] Cryptographic Fingerprint:
    MD5  : 5d41402abc4b2a76b9719d911017c592
    SHA1 : aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d

[+] EXIF Metadata:
    format        : JPEG
    dimensions    : 4032 x 3024 pixels
    possible_gps  : True  ← FORENSIC ALERT!
🎯 Forensic Use Cases
Verifying photo authenticity in court
Identifying device used to create a file
Recovering GPS location from crime scene photos
Detecting tampered or altered documents
📁 Project Structure
file-metadata-extractor/
├── metadata_extractor.py    # Main extraction script
├── README.md                # Documentation
└── sample_report.json       # Example output report
📜 Disclaimer
For authorized forensic and educational use only.
👤 Author
Sivani Sri.N 
B Tech Cyber Forensics and Information Security 
LinkedIn: https://www.linkedin.com/in/sivani-sri-n-b135bb303?utm_source=share_via&utm_content=profile&utm_medium=member_android
