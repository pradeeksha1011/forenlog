# FORENLOG – Detailed Engineering & Development Documentation

This document explains **how ForenLog was designed, architected, implemented, tested, and prepared for Windows deployment**—covering every module, design decision, Windows API call, error-handling path, and verification procedure.

---

## 1. Design Philosophy & Forensic Principles

Digital forensic acquisition tools must satisfy three strict requirements:

1. **Non-Destructive Source Handling**: Never delete (`wevtutil cl`), clear, truncate, or modify existing Windows Event Log files (`%SystemRoot%\System32\Winevt\Logs\*.evtx`). ForenLog only invokes `wevtutil epl <Channel> <Destination>` (Export Log) into a brand-new folder on the external USB drive.
2. **Evidence Isolation & Non-Overwrite**: Every acquisition run generates a unique timestamped directory (`FORENLOG/Evidence/CASE_YYYYMMDD_HHMMSS/`), with automatic collision suffixes (`_01`, `_02`, ...) if two runs start within the same second. Output files are never overwritten.
3. **Transparent Integrity & Limitations**:
   - Post-acquisition integrity is tracked immediately via SHA-256 hashing (`SHA256_Manifest.txt`), never claiming that hashing proves original source authenticity.
   - Live acquisition side effects (process launch, OS handles) are explicitly documented in `computer_information.txt` and `Collection_Report.txt`.
   - Security boundaries are respected: if the user lacks local Administrator rights, `Security.evtx` fails cleanly with clear UAC elevation guidance rather than attempting privilege escalation or UAC bypasses.

---

## 2. Step-by-Step Development Architecture

The codebase is organized into **9 independent, single-responsibility Python modules** under `forenlog/`:

### Module 1: `config.py` (Central Configuration & Domain Models)
- Defines immutable application metadata (`APP_NAME`, `APP_VERSION`, `GUI_TITLE`).
- Defines `EventChannelConfig` dataclass and `EVENT_CHANNELS` tuple mapping the 5 forensic targets:
  1. `System` -> `System.evtx`
  2. `Application` -> `Application.evtx`
  3. `Security` -> `Security.evtx` (`requires_admin=True`)
  4. `Setup` -> `Setup.evtx`
  5. `Microsoft-Windows-PowerShell/Operational` -> `PowerShell_Operational.evtx`
- Stores standardized forensic disclaimers (`FORENSIC_DISCLAIMER`, `INTEGRITY_NOTE`, `LIVE_SYSTEM_NOTE`) and the `format_bytes()` helper.

### Module 2: `permissions.py` (Privilege Detection)
- Uses `ctypes.windll.shell32.IsUserAnAdmin()` to detect whether `ForenLog.exe` is running under an elevated Administrator token.
- Returns a structured `PrivilegeStatus` object containing both display labels and `ELEVATION_INSTRUCTIONS` ("Right-click ForenLog.exe -> Run as administrator").

### Module 3: `system_info.py` (Target Host Snapshot)
- Collects host metadata without external dependencies:
  - **Computer Name**: `COMPUTERNAME` / `platform.node()` / `socket.gethostname()`.
  - **Windows Edition & Version**: Queries Windows Registry `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion` via `winreg` (`ProductName`, `DisplayVersion`, `CurrentBuildNumber`, `UBR`). Includes logic for Windows 11 builds (`CurrentBuildNumber >= 22000`) where Microsoft's registry `ProductName` string still reads `"Windows 10"`, normalizing it accurately to `"Windows 11"`.
  - **Architecture**: Resolves `64-bit` vs `32-bit` alongside `platform.machine()`.
  - **Username**: `USERDOMAIN\username` via `getpass.getuser()`.
  - **Persistence**: `save_system_info()` uses atomic `.tmp` -> `.replace()` writing to `System_Information/computer_information.txt`.

### Module 4: `usb_detector.py` (Removable Media Detection & Validation)
- Queries native Win32 Kernel32 APIs via `ctypes`:
  - `GetLogicalDrives()` bitmask to enumerate mounted drive letters (`A:\`–`Z:\`).
  - `GetDriveTypeW()` filtering specifically for `DRIVE_REMOVABLE (2)` so internal fixed disks (`C:\`, `D:\`) are excluded from the USB list.
  - `GetVolumeInformationW()` to extract Volume Label and File System (`FAT32`, `exFAT`, `NTFS`).
  - `shutil.disk_usage()` to read exact free and total bytes.
  - `_check_directory_writable()` performs a safe zero-byte probe file write and immediate cleanup to detect hardware write-protection or NTFS permission blocks.
- `get_running_drive_root()` inspects `sys.executable` (when frozen) or `__file__` so the GUI automatically pre-selects the USB drive from which `ForenLog.exe` was launched.
- `validate_usb_destination()` verifies path existence, directory type, write access, and minimum required free space (`50 MB` default).

### Module 5: `hash_verifier.py` (SHA-256 Integrity Engine)
- `calculate_sha256()` reads files in **1 MB streaming chunks** so even multi-hundred-megabyte `.evtx` files hash quickly with constant memory usage.
- `write_sha256_manifest()` atomically writes `Integrity/SHA256_Manifest.txt` with filename, relative path, byte size, collection timestamp, SHA-256 digest, and the integrity scope note.
- `verify_manifest()` parses `SHA256_Manifest.txt`, guards against relative path traversal outside `case_root`, recalculates SHA-256 for every listed file, and assigns:
  - `HASH MATCH` (digest matches)
  - `HASH MISMATCH` (file altered/corrupted)
  - `VERIFICATION FAILED` (missing file, unreadable file, or empty/corrupt manifest)

### Module 6: `log_collector.py` (Event Log Export & Case Orchestration)
- `create_case_structure()` creates the exact directory tree under `<USB>:\FORENLOG\Evidence\CASE_YYYYMMDD_HHMMSS\`.
- `LogCollector` executes `wevtutil epl <ChannelName> <DestPath>` via `subprocess.Popen` (with `CREATE_NO_WINDOW` on Windows to prevent console window flashes).
- **Non-blocking & Cancellable**: Polls subprocess completion against a `threading.Event` (`cancel_event`) and timeout (`180s`). If cancelled mid-export, terminates `wevtutil`, removes incomplete partial `.evtx` files, and marks remaining channels `CANCELLED`.
- **Error Classification (`_classify_wevtutil_error`)**: Translates Windows exit codes (`5` Access Denied, `15007` Channel Not Found, `112` Disk Full) into clear forensic diagnostics. No failed channel is ever silently skipped.
- Attaches a case-specific `forenlog_execution.log` inside `Reports\` for full auditability.

### Module 7: `report_generator.py` (Forensic TXT & CSV Reports)
- Produces two synchronized reports inside `Reports\`:
  - `Collection_Report.txt`: Executive summary, system metadata, acquisition metrics, per-channel details (status, timestamp, size, SHA-256, error details), verification summary, live-system notice, and mandatory `FORENSIC_DISCLAIMER`.
  - `Collection_Report.csv`: Machine-readable tabular report (1 row per channel) suitable for SIEM ingestion, case management tools, or Excel review.

### Module 8 & 9: `gui.py` & `main.py` (Forensic Dashboard & Entry Point)
- Built with `tkinter` + `ttk` (`clam` theme + custom slate/navy forensic palette).
- **Thread-Safe Architecture**:
  - Clicking **Start Collection** spawns a daemon `threading.Thread`.
  - Progress updates, per-file results, and completion summaries are pushed into a `queue.Queue`.
  - The main Tkinter event loop polls the queue every `100 ms` via `root.after(...)`, keeping the UI completely responsive and allowing instant **Cancel Collection** interaction.
- `main.py` ensures sibling imports work seamlessly whether run as `python main.py` from any directory or bundled as a single-file PyInstaller binary (`sys.frozen`).

---

## 3. Verification & Testing Methodology

All core modules were verified with `pytest` (`tests/test_forenlog.py`):

| Test Area | Verification Method |
|---|---|
| USB Drive Detection | Mocked `GetLogicalDrives`, `GetDriveTypeW`, `GetVolumeInformationW`, `shutil.disk_usage`, and write probe |
| Destination Validation | Tested missing paths, read-only destinations, and insufficient free space (`< 50 MB`) |
| Unique Case Folders | Verified `CASE_YYYYMMDD_HHMMSS` creation and `_01` collision suffixing |
| System Info Collection | Mocked Windows 11 Registry build `22631` normalization & `computer_information.txt` output |
| SHA-256 & Verification | Verified chunked hashing, manifest parsing, `HASH MATCH`, tampered `HASH MISMATCH`, and deleted-file `VERIFICATION FAILED` |
| Event Log Collection | Mocked `wevtutil` mixed success, Exit 5 (`Access denied` + admin guidance), Exit 15007 (`Channel not found`), disk space guard, and mid-run `threading.Event` cancellation |
| TXT & CSV Reports | Verified all required metadata columns, examiner name, hashes, status, and exact disclaimer text |

### Environment Limitations Observed
- During automated development in a restricted sandboxed shell, running `wevtutil epl System` returned `Access is denied` due to sandbox token restrictions; therefore, end-to-end `.evtx` binary export was verified via mocked `wevtutil` subprocess tests, while live GUI rendering, system info collection (`Windows 11 Home Single Language 25H2`, Build `26200.9974`, `64-bit`), destination validation, and layout were verified by running the real Tkinter application on Windows.
- Packaging into `ForenLog.exe` via `build.bat` requires running `build.bat` in an environment where PyInstaller is installed (with internet access or cached wheel if installing via `pip`).
