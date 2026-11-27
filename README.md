# FORENLOG – USB-Based Automated Windows Event Log Collection System

**ForenLog** is a portable Windows 10/11 desktop forensic acquisition utility built with Python and Tkinter/ttk. Designed for authorized digital forensic investigators, it runs manually from a USB pen drive on a powered-on target Windows system, exports standard and operational Windows Event Logs in native `.evtx` format directly onto the USB drive, records target host metadata, generates SHA-256 integrity manifests, verifies file integrity, and produces structured TXT and CSV forensic reports.

> **Forensic Integrity & Ethics Principle:** ForenLog never clears, deletes, overwrites, or modifies existing Windows Event Logs on the target host, never executes automatically on USB insertion, and never bypasses Windows security permissions or UAC controls.

---

## Application Screenshot

![ForenLog Forensic Investigation Dashboard](screenshots/forenlog_dashboard.png)

---

## Key Features

- **Portable USB Execution**: Runs manually from a USB pen drive (`ForenLog.exe` via PyInstaller) with no Python installation required on the target Windows 10/11 laptop.
- **Forensic Investigation Dashboard (Tkinter/ttk)**:
  - **Header**: Application name, subtitle, version (`v1.0.0`), and live local system clock.
  - **System Information Panel**: Computer Name, Windows Edition (including Windows 11 build detection), Windows Version, Architecture (32-bit/64-bit), Current Username, Collection Date/Time, and Administrator Privilege Status badge.
  - **USB Destination Panel**: Automatically enumerates removable USB drives (`GetDriveTypeW == DRIVE_REMOVABLE`), displays drive letter, volume label, filesystem, free/total space, writability status, and Examiner Name input.
  - **Log Channel Selection**: Individual checkboxes for `System.evtx`, `Application.evtx`, `Security.evtx`, `Setup.evtx`, and `Windows PowerShell Operational.evtx`, plus `Select All`, `Deselect All`, `Start Collection`, and `Cancel Collection`.
  - **Live Progress & Activity Console**: Non-blocking background acquisition thread, progress bar, per-file status badges, and detailed error diagnostics.
  - **Completion, Verification & Reporting**: Case totals, SHA-256 verification status (`HASH MATCH` / `HASH MISMATCH` / `VERIFICATION FAILED`), `Verify SHA-256`, `Open Evidence Folder`, and `Generate Report`.
- **Unique Evidence Folder Hierarchy**: Every acquisition creates a timestamped `CASE_YYYYMMDD_HHMMSS` folder so previous evidence is never overwritten.
- **SHA-256 Manifest & Re-Verification**: Streaming 1 MB chunked SHA-256 calculation saved to `Integrity/SHA256_Manifest.txt`, with on-demand re-verification.
- **Automated Forensic Reports**: Exports both `Collection_Report.txt` and `Collection_Report.csv` including the official acquisition disclaimer.

---

## Software Requirements

### Running from Source (Development / Testing)
- **Operating System**: Windows 10 or Windows 11 (64-bit or 32-bit)
- **Python**: Python 3.12+ (with built-in Tkinter/ttk)
- **Windows Utilities**: `wevtutil.exe` (built into Windows 10/11)
- **Python Packages** (for testing and packaging):
  - `pytest >= 8.0.0`
  - `pyinstaller >= 6.0.0`

### Running Packaged `ForenLog.exe` on Target Laptop
- Windows 10 or Windows 11 (powered ON)
- No Python installation required
- Writable USB pen drive with sufficient free disk space (at least 50 MB recommended)

---

## Project Folder Structure

```text
forenlog/
├── __init__.py
├── main.py                  # Application entry point
├── config.py                # Constants, channel definitions, disclaimers
├── permissions.py           # Administrator privilege detection & elevation guidance
├── system_info.py           # Target host OS, hardware, user, and registry metadata
├── usb_detector.py          # Windows removable USB drive detection & validation
├── log_collector.py         # wevtutil EVTX export engine, case creation, cancellation
├── hash_verifier.py         # SHA-256 hashing, manifest writing, and re-verification
├── report_generator.py      # TXT and CSV forensic collection report generation
├── gui.py                   # Tkinter/ttk Forensic Investigation Dashboard
├── build.bat                # PyInstaller script to build portable ForenLog.exe
├── requirements.txt         # Test & build dependencies
├── README.md                # User & deployment documentation
├── DEVELOPMENT_DOCUMENTATION.md  # Detailed architecture & engineering walkthrough
└── tests/
    ├── conftest.py
    └── test_forenlog.py     # Automated unit & mocked integration tests
```

---

## Installation Steps (Development Environment)

1. Open PowerShell or Command Prompt and navigate to the project folder:
   ```powershell
   cd D:\PSGR\Pradeeksha\forenlog
   ```
2. Install development/build dependencies:
   ```powershell
   python -m pip install -r requirements.txt
   ```
3. Run the automated test suite:
   ```powershell
   python -m pytest tests/test_forenlog.py -v
   ```
4. Launch the application from source:
   ```powershell
   python main.py
   ```

---

## How to Build `ForenLog.exe`

1. Ensure Python 3.12+ and PyInstaller are installed (`requirements.txt`).
2. Double-click `build.bat` or run it from Command Prompt inside `forenlog\`:
   ```cmd
   cd /d D:\PSGR\Pradeeksha\forenlog
   build.bat
   ```
3. PyInstaller generates the standalone portable executable at:
   ```text
   D:\PSGR\Pradeeksha\forenlog\dist\ForenLog.exe
   ```

---

## How to Run from a USB Pen Drive

1. Format or prepare a writable USB pen drive with sufficient free space.
2. Copy `dist\ForenLog.exe` onto the USB pen drive (e.g., `E:\ForenLog.exe`).
3. Insert the USB drive into the powered-on target Windows 10 or Windows 11 laptop.
   *(ForenLog does NOT auto-run on insertion; the investigator launches it manually.)*
4. Launch ForenLog:
   - **Standard execution**: Double-click `E:\ForenLog.exe`.
   - **Elevated execution (recommended for `Security.evtx`)**: Right-click `E:\ForenLog.exe` and select **Run as administrator**, then accept the Windows UAC prompt.

---

## How to Collect Windows Event Logs

1. Verify **System Information** in Panel B and confirm whether **Admin Privileges** shows `Administrator (Elevated)`.
2. In Panel C, select your connected USB drive from **Connected USB Drives** (click **Refresh** if inserted after launch) and enter the **Examiner Name**.
3. In Panel D, choose which event logs to acquire (or click **Select All**):
   - `System.evtx` (`System`)
   - `Application.evtx` (`Application`)
   - `Security.evtx` (`Security` — requires Administrator privileges)
   - `Setup.evtx` (`Setup`)
   - `Windows PowerShell Operational.evtx` (`Microsoft-Windows-PowerShell/Operational`)
4. Click **Start Collection**. You can click **Cancel Collection** at any time to stop safely.
5. ForenLog creates the following structure on the selected USB drive:
   ```text
   <USB_DRIVE>:\FORENLOG\Evidence\CASE_YYYYMMDD_HHMMSS\
   ├── Windows_Logs\
   │   ├── System.evtx
   │   ├── Application.evtx
   │   ├── Security.evtx
   │   ├── Setup.evtx
   │   └── PowerShell_Operational.evtx
   ├── System_Information\
   │   └── computer_information.txt
   ├── Integrity\
   │   └── SHA256_Manifest.txt
   └── Reports\
       ├── Collection_Report.txt
       ├── Collection_Report.csv
       └── forenlog_execution.log
   ```

---

## How to Verify SHA-256 Hashes

1. Immediately after acquisition, ForenLog computes the SHA-256 hash of each exported `.evtx` file, records it in `Integrity\SHA256_Manifest.txt`, and runs an initial verification check.
2. To re-verify at any time (immediately or later in the forensic lab), click **Verify SHA-256** in Panel F:
   - If a collection just completed, ForenLog verifies that case's manifest.
   - If no collection is active in the current session, a file picker lets you select any `SHA256_Manifest.txt`.
3. Outcomes displayed:
   - **`HASH MATCH`**: Recalculated SHA-256 digest matches the manifest record for every file.
   - **`HASH MISMATCH`**: A file's current hash differs from the manifest (indicates post-acquisition modification or corruption).
   - **`VERIFICATION FAILED`**: A listed file is missing, unreadable, or the manifest is invalid.

> **Important Forensic Caveat:** A matching SHA-256 hash verifies post-acquisition file integrity between export and verification. It does **not** prove the authenticity or completeness of the original source evidence on the target machine.

---

## How to Generate Reports

- TXT and CSV reports (`Collection_Report.txt` and `Collection_Report.csv`) are automatically generated inside `Reports\` upon completion.
- If you update the **Examiner Name** after acquisition, click **Generate Report** in Panel F to regenerate both reports with the updated examiner metadata.
- Click **Open Evidence Folder** to inspect all exported `.evtx` files, `computer_information.txt`, `SHA256_Manifest.txt`, and reports directly in Windows Explorer.

---

## Limitations

- **Powered-On Host Required**: ForenLog acquires live Windows Event Logs via `wevtutil` and requires the target Windows 10/11 system to be powered on and logged in. It does not perform offline/powered-off disk imaging.
- **Privilege Boundaries**: `Security.evtx` (and certain restricted channels) require elevated local Administrator privileges. Standard users will receive an `Access denied` error for `Security.evtx` and must re-launch via *Run as administrator*.
- **Live System Footprint**: Running any executable on a live Windows host generates minor system activity (process creation, file handles, audit logs). ForenLog documents this explicitly in reports and never clears or alters existing logs.
- **Test Environment Note**: Automated tests (`tests/test_forenlog.py`) validate logic using mocked `wevtutil` subprocesses and mocked Win32 drive APIs where elevated privileges or physical USB hardware are not attached during automated runs. Real `wevtutil` export on Windows requires running on an actual Windows 10/11 session (with Administrator elevation for `Security`).

---

## Troubleshooting

| Symptom | Cause | Resolution |
|---|---|---|
| `Security.evtx` fails with **Access denied** | ForenLog launched as Standard User | Close ForenLog, right-click `ForenLog.exe` -> **Run as administrator**. |
| **No removable USB drives detected** | USB drive not formatted/mounted or fixed disk used | Re-insert USB drive, wait for Windows mount, click **Refresh** (or use **Browse...** for lab testing). |
| **Event channel not found** | Optional channel disabled or absent on OS edition | Expected on some Windows SKUs; ForenLog logs the missing channel without halting other logs. |
| **Insufficient storage space** | Less than 50 MB free on target USB drive | Free space on USB drive or use a larger removable drive. |
| **GUI freezes? (Prevented)** | Long export on large EVTX file | Acquisition runs on a background worker thread; use **Cancel Collection** if needed. |
