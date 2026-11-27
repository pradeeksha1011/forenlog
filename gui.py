"""Tkinter/ttk forensic dashboard GUI for ForenLog."""

from __future__ import annotations

import logging
import os
import queue
import sys
import threading
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Dict, List, Optional

from config import (
    APP_NAME,
    APP_SUBTITLE,
    APP_VERSION,
    EVENT_CHANNELS,
    GUI_TITLE,
    MIN_REQUIRED_FREE_BYTES,
    EventChannelConfig,
    format_bytes,
)
from hash_verifier import (
    STATUS_HASH_MATCH,
    STATUS_HASH_MISMATCH,
    STATUS_VERIFICATION_FAILED,
    VerificationSummary,
    verify_manifest,
)
from log_collector import (
    STATUS_CANCELLED,
    STATUS_FAILED,
    STATUS_SUCCESS,
    CollectionSummary,
    LogCollectionItemResult,
    LogCollector,
)
from permissions import ELEVATION_INSTRUCTIONS
from report_generator import ReportMetadata, generate_reports
from system_info import SystemInfo, collect_system_info
from usb_detector import (
    USBDriveInfo,
    detect_usb_drives,
    get_running_drive_root,
    validate_usb_destination,
)

logger = logging.getLogger("forenlog")

# Forensic Dashboard Color Palette
PALETTE = {
    "bg_main": "#F1F5F9",
    "bg_card": "#FFFFFF",
    "bg_header": "#0F172A",
    "bg_subbar": "#1E293B",
    "border": "#CBD5E1",
    "text_primary": "#0F172A",
    "text_secondary": "#475569",
    "text_muted": "#64748B",
    "accent": "#0284C7",
    "accent_hover": "#0369A1",
    "accent_light": "#38BDF8",
    "success_bg": "#DCFCE7",
    "success_fg": "#166534",
    "warn_bg": "#FEF3C7",
    "warn_fg": "#92400E",
    "error_bg": "#FEE2E2",
    "error_fg": "#991B1B",
    "neutral_bg": "#E2E8F0",
    "neutral_fg": "#334155",
    "console_bg": "#0B1120",
    "console_fg": "#E2E8F0",
}


class ForenLogApp:
    """Main Tkinter GUI application controller for ForenLog."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title(GUI_TITLE)
        self.root.geometry("1280x900")
        self.root.minsize(1060, 820)
        self.root.configure(bg=PALETTE["bg_main"])

        self.system_info: SystemInfo = collect_system_info()
        self.usb_drives: List[USBDriveInfo] = []
        self.selected_destination_path: Optional[str] = None
        self.channel_vars: Dict[str, tk.BooleanVar] = {}

        self._event_queue: queue.Queue = queue.Queue()
        self._cancel_event: Optional[threading.Event] = None
        self._worker_thread: Optional[threading.Thread] = None
        self._is_collecting: bool = False
        self._current_summary: Optional[CollectionSummary] = None
        self._current_verification: Optional[VerificationSummary] = None

        self._configure_styles()
        self._build_ui()
        self._populate_system_info()
        self.refresh_usb_drives()
        self._start_clock()
        self._poll_worker_queue()

    def _configure_styles(self) -> None:
        """Configure ttk styles for a modern forensic desktop interface."""
        style = ttk.Style(self.root)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        style.configure("TFrame", background=PALETTE["bg_main"])
        style.configure("Card.TFrame", background=PALETTE["bg_card"])
        style.configure(
            "CardTitle.TLabel",
            background=PALETTE["bg_card"],
            foreground=PALETTE["text_primary"],
            font=("Segoe UI", 10, "bold"),
        )
        style.configure(
            "FieldLabel.TLabel",
            background=PALETTE["bg_card"],
            foreground=PALETTE["text_secondary"],
            font=("Segoe UI", 9, "bold"),
        )
        style.configure(
            "FieldValue.TLabel",
            background=PALETTE["bg_card"],
            foreground=PALETTE["text_primary"],
            font=("Segoe UI", 9),
        )
        style.configure(
            "Card.TCheckbutton",
            background=PALETTE["bg_card"],
            foreground=PALETTE["text_primary"],
            font=("Segoe UI", 9),
        )
        style.configure(
            "Primary.TButton",
            background=PALETTE["accent"],
            foreground="#FFFFFF",
            font=("Segoe UI", 9, "bold"),
            padding=(12, 6),
            borderwidth=0,
        )
        style.map(
            "Primary.TButton",
            background=[("active", PALETTE["accent_hover"]), ("disabled", "#94A3B8")],
            foreground=[("disabled", "#E2E8F0")],
        )
        style.configure(
            "Danger.TButton",
            background="#DC2626",
            foreground="#FFFFFF",
            font=("Segoe UI", 9, "bold"),
            padding=(12, 6),
            borderwidth=0,
        )
        style.map(
            "Danger.TButton",
            background=[("active", "#B91C1C"), ("disabled", "#CBD5E1")],
            foreground=[("disabled", "#64748B")],
        )
        style.configure(
            "Secondary.TButton",
            background="#E2E8F0",
            foreground=PALETTE["text_primary"],
            font=("Segoe UI", 9),
            padding=(10, 5),
            borderwidth=0,
        )
        style.map(
            "Secondary.TButton",
            background=[("active", "#CBD5E1"), ("disabled", "#F1F5F9")],
            foreground=[("disabled", "#94A3B8")],
        )
        style.configure(
            "Forensic.Horizontal.TProgressbar",
            troughcolor="#E2E8F0",
            background=PALETTE["accent"],
            thickness=16,
            borderwidth=0,
        )

    def _create_card(self, parent: tk.Widget, title: str) -> tk.Frame:
        """Create a bordered white panel card with a title bar."""
        outer = tk.Frame(
            parent,
            bg=PALETTE["bg_card"],
            highlightbackground=PALETTE["border"],
            highlightthickness=1,
        )
        header = tk.Frame(outer, bg="#F8FAFC")
        header.pack(fill="x")

        tk.Label(
            header,
            text=title,
            bg="#F8FAFC",
            fg=PALETTE["text_primary"],
            font=("Segoe UI", 9, "bold"),
            anchor="w",
        ).pack(side="left", padx=12, pady=5)

        tk.Frame(outer, bg=PALETTE["border"], height=1).pack(fill="x")
        body = tk.Frame(outer, bg=PALETTE["bg_card"], padx=12, pady=8)
        body.pack(fill="both", expand=True)
        return body

    def _build_ui(self) -> None:
        """Construct all six dashboard sections (A through F)."""
        # A. HEADER
        header = tk.Frame(self.root, bg=PALETTE["bg_header"])
        header.pack(fill="x")

        left_hdr = tk.Frame(header, bg=PALETTE["bg_header"])
        left_hdr.pack(side="left", padx=18, pady=10)

        title_row = tk.Frame(left_hdr, bg=PALETTE["bg_header"])
        title_row.pack(anchor="w")
        tk.Label(
            title_row,
            text=APP_NAME,
            bg=PALETTE["bg_header"],
            fg="#FFFFFF",
            font=("Segoe UI", 16, "bold"),
        ).pack(side="left")
        tk.Label(
            title_row,
            text=f"  v{APP_VERSION}",
            bg=PALETTE["bg_subbar"],
            fg=PALETTE["accent_light"],
            font=("Consolas", 9, "bold"),
            padx=8,
            pady=2,
        ).pack(side="left", padx=(10, 0))

        tk.Label(
            left_hdr,
            text=APP_SUBTITLE,
            bg=PALETTE["bg_header"],
            fg="#94A3B8",
            font=("Segoe UI", 9),
        ).pack(anchor="w", pady=(2, 0))

        right_hdr = tk.Frame(header, bg=PALETTE["bg_header"])
        right_hdr.pack(side="right", padx=18, pady=10)
        self.clock_var = tk.StringVar(value=datetime.now().strftime("%Y-%m-%d  %H:%M:%S"))
        tk.Label(
            right_hdr,
            text="LOCAL SYSTEM TIME",
            bg=PALETTE["bg_header"],
            fg="#94A3B8",
            font=("Segoe UI", 7, "bold"),
            anchor="e",
        ).pack(anchor="e")
        tk.Label(
            right_hdr,
            textvariable=self.clock_var,
            bg=PALETTE["bg_header"],
            fg=PALETTE["accent_light"],
            font=("Consolas", 11, "bold"),
            anchor="e",
        ).pack(anchor="e")

        # Footer notice (packed before content so it is always anchored at bottom)
        footer = tk.Frame(self.root, bg="#E2E8F0", height=26)
        footer.pack(fill="x", side="bottom")
        footer.pack_propagate(False)
        tk.Label(
            footer,
            text=(
                "ForenLog operates in read-only forensic acquisition mode for source logs: "
                "it never clears, deletes, or modifies original Windows Event Logs."
            ),
            bg="#E2E8F0",
            fg=PALETTE["text_secondary"],
            font=("Segoe UI", 8),
        ).pack(side="left", padx=14, pady=3)

        # Main 2-column content area
        content = tk.Frame(self.root, bg=PALETTE["bg_main"])
        content.pack(fill="both", expand=True, padx=14, pady=6)
        content.columnconfigure(0, weight=52, uniform="col")
        content.columnconfigure(1, weight=48, uniform="col")
        content.rowconfigure(0, weight=1)

        left_col = tk.Frame(content, bg=PALETTE["bg_main"])
        left_col.grid(row=0, column=0, sticky="nsew", padx=(0, 8))

        right_col = tk.Frame(content, bg=PALETTE["bg_main"])
        right_col.grid(row=0, column=1, sticky="nsew", padx=(8, 0))

        # B. SYSTEM INFORMATION PANEL
        sys_body = self._create_card(left_col, "B. SYSTEM INFORMATION")
        sys_body.master.pack(fill="x", pady=(0, 8))
        sys_body.columnconfigure(1, weight=1)

        self.sys_vars: Dict[str, tk.StringVar] = {
            "computer_name": tk.StringVar(),
            "windows_edition": tk.StringVar(),
            "windows_version": tk.StringVar(),
            "architecture": tk.StringVar(),
            "username": tk.StringVar(),
            "collection_datetime": tk.StringVar(),
        }
        sys_rows = [
            ("Computer Name:", "computer_name"),
            ("Windows Edition:", "windows_edition"),
            ("Windows Version:", "windows_version"),
            ("System Architecture:", "architecture"),
            ("Current Username:", "username"),
            ("Collection Date/Time:", "collection_datetime"),
        ]
        for r_idx, (label_text, key) in enumerate(sys_rows):
            ttk.Label(sys_body, text=label_text, style="FieldLabel.TLabel").grid(
                row=r_idx, column=0, sticky="w", pady=1, padx=(0, 10)
            )
            ttk.Label(sys_body, textvariable=self.sys_vars[key], style="FieldValue.TLabel").grid(
                row=r_idx, column=1, sticky="w", pady=1
            )

        ttk.Label(sys_body, text="Admin Privileges:", style="FieldLabel.TLabel").grid(
            row=len(sys_rows), column=0, sticky="w", pady=(3, 1), padx=(0, 10)
        )
        self.admin_badge = tk.Label(
            sys_body,
            text="",
            font=("Segoe UI", 8, "bold"),
            padx=8,
            pady=2,
        )
        self.admin_badge.grid(row=len(sys_rows), column=1, sticky="w", pady=(3, 1))

        # C. USB INFORMATION PANEL
        usb_body = self._create_card(left_col, "C. USB DESTINATION & EXAMINER")
        usb_body.master.pack(fill="x", pady=(0, 8))
        usb_body.columnconfigure(1, weight=1)

        ttk.Label(usb_body, text="Connected USB Drives:", style="FieldLabel.TLabel").grid(
            row=0, column=0, sticky="w", pady=3, padx=(0, 8)
        )
        usb_select_row = tk.Frame(usb_body, bg=PALETTE["bg_card"])
        usb_select_row.grid(row=0, column=1, sticky="ew", pady=3)
        usb_select_row.columnconfigure(0, weight=1)

        self.usb_combo_var = tk.StringVar()
        self.usb_combo = ttk.Combobox(
            usb_select_row,
            textvariable=self.usb_combo_var,
            state="readonly",
            font=("Segoe UI", 9),
        )
        self.usb_combo.grid(row=0, column=0, sticky="ew", padx=(0, 6))
        self.usb_combo.bind("<<ComboboxSelected>>", self._on_usb_selected)

        self.refresh_btn = ttk.Button(
            usb_select_row,
            text="Refresh",
            style="Secondary.TButton",
            command=self.refresh_usb_drives,
        )
        self.refresh_btn.grid(row=0, column=1, padx=(0, 4))

        self.browse_btn = ttk.Button(
            usb_select_row,
            text="Browse...",
            style="Secondary.TButton",
            command=self._browse_custom_destination,
        )
        self.browse_btn.grid(row=0, column=2)

        self.usb_letter_var = tk.StringVar(value="-")
        self.usb_label_var = tk.StringVar(value="-")
        self.usb_space_var = tk.StringVar(value="-")
        self.usb_status_var = tk.StringVar(value="Detecting USB drives...")

        usb_fields = [
            ("USB Drive Letter:", self.usb_letter_var),
            ("USB Volume Label:", self.usb_label_var),
            ("Available Storage:", self.usb_space_var),
        ]
        for idx, (lbl, var) in enumerate(usb_fields, start=1):
            ttk.Label(usb_body, text=lbl, style="FieldLabel.TLabel").grid(
                row=idx, column=0, sticky="w", pady=2, padx=(0, 8)
            )
            ttk.Label(usb_body, textvariable=var, style="FieldValue.TLabel").grid(
                row=idx, column=1, sticky="w", pady=2
            )

        ttk.Label(usb_body, text="Destination Status:", style="FieldLabel.TLabel").grid(
            row=4, column=0, sticky="w", pady=3, padx=(0, 8)
        )
        self.usb_status_label = tk.Label(
            usb_body,
            textvariable=self.usb_status_var,
            font=("Segoe UI", 8, "bold"),
            padx=8,
            pady=2,
            anchor="w",
            wraplength=360,
            justify="left",
        )
        self.usb_status_label.grid(row=4, column=1, sticky="w", pady=3)

        ttk.Label(usb_body, text="Examiner Name:", style="FieldLabel.TLabel").grid(
            row=5, column=0, sticky="w", pady=(6, 2), padx=(0, 8)
        )
        self.examiner_var = tk.StringVar(value=self.system_info.username.split("\\")[-1])
        self.examiner_entry = ttk.Entry(usb_body, textvariable=self.examiner_var, font=("Segoe UI", 9))
        self.examiner_entry.grid(row=5, column=1, sticky="ew", pady=(6, 2))

        # D. LOG COLLECTION PANEL
        log_body = self._create_card(left_col, "D. WINDOWS EVENT LOG CHANNELS")
        log_body.master.pack(fill="both", expand=True)

        for ch in EVENT_CHANNELS:
            var = tk.BooleanVar(value=True)
            self.channel_vars[ch.key] = var
            row_frame = tk.Frame(log_body, bg=PALETTE["bg_card"])
            row_frame.pack(fill="x", pady=2)

            cb = ttk.Checkbutton(
                row_frame,
                text=ch.display_label,
                variable=var,
                style="Card.TCheckbutton",
            )
            cb.pack(side="left")

            if ch.requires_admin:
                tk.Label(
                    row_frame,
                    text="Admin Required",
                    bg=PALETTE["warn_bg"],
                    fg=PALETTE["warn_fg"],
                    font=("Segoe UI", 7, "bold"),
                    padx=6,
                    pady=1,
                ).pack(side="left", padx=(8, 0))

            tk.Label(
                row_frame,
                text=f"[{ch.channel_name}]",
                bg=PALETTE["bg_card"],
                fg=PALETTE["text_muted"],
                font=("Consolas", 7),
            ).pack(side="right", padx=(6, 0))

        btn_bar = tk.Frame(log_body, bg=PALETTE["bg_card"])
        btn_bar.pack(fill="x", pady=(8, 0))

        self.select_all_btn = ttk.Button(
            btn_bar, text="Select All", style="Secondary.TButton", command=self.select_all_channels
        )
        self.select_all_btn.pack(side="left", padx=(0, 6))

        self.deselect_all_btn = ttk.Button(
            btn_bar, text="Deselect All", style="Secondary.TButton", command=self.deselect_all_channels
        )
        self.deselect_all_btn.pack(side="left")

        self.cancel_btn = ttk.Button(
            btn_bar,
            text="Cancel Collection",
            style="Danger.TButton",
            command=self.cancel_collection,
            state="disabled",
        )
        self.cancel_btn.pack(side="right", padx=(6, 0))

        self.start_btn = ttk.Button(
            btn_bar,
            text="Start Collection",
            style="Primary.TButton",
            command=self.start_collection,
        )
        self.start_btn.pack(side="right")

        # E. COLLECTION PROGRESS PANEL
        prog_body = self._create_card(right_col, "E. COLLECTION PROGRESS & ACTIVITY LOG")
        prog_body.master.pack(fill="both", expand=True, pady=(0, 10))

        activity_row = tk.Frame(prog_body, bg=PALETTE["bg_card"])
        activity_row.pack(fill="x", pady=(0, 6))
        ttk.Label(activity_row, text="Current Activity:", style="FieldLabel.TLabel").pack(side="left")
        self.activity_var = tk.StringVar(value="Ready to start forensic log collection.")
        ttk.Label(activity_row, textvariable=self.activity_var, style="FieldValue.TLabel").pack(
            side="left", padx=(8, 0)
        )

        self.progress_var = tk.DoubleVar(value=0.0)
        self.progress_bar = ttk.Progressbar(
            prog_body,
            variable=self.progress_var,
            maximum=100.0,
            style="Forensic.Horizontal.TProgressbar",
        )
        self.progress_bar.pack(fill="x", pady=(0, 8))

        metrics_row = tk.Frame(prog_body, bg=PALETTE["bg_card"])
        metrics_row.pack(fill="x", pady=(0, 8))

        self.status_var = tk.StringVar(value="Idle")
        self.success_list_var = tk.StringVar(value="0 collected")
        self.failed_list_var = tk.StringVar(value="0 failed")

        for title_txt, val_var, bg_c, fg_c in (
            ("Status:", self.status_var, PALETTE["neutral_bg"], PALETTE["neutral_fg"]),
            ("Succeeded:", self.success_list_var, PALETTE["success_bg"], PALETTE["success_fg"]),
            ("Failed:", self.failed_list_var, PALETTE["error_bg"], PALETTE["error_fg"]),
        ):
            tk.Label(
                metrics_row,
                text=title_txt,
                bg=PALETTE["bg_card"],
                fg=PALETTE["text_secondary"],
                font=("Segoe UI", 8, "bold"),
            ).pack(side="left", padx=(0, 4))
            tk.Label(
                metrics_row,
                textvariable=val_var,
                bg=bg_c,
                fg=fg_c,
                font=("Segoe UI", 8, "bold"),
                padx=8,
                pady=2,
            ).pack(side="left", padx=(0, 12))

        tk.Label(
            prog_body,
            text="Acquisition Output, Errors & Verification Log:",
            bg=PALETTE["bg_card"],
            fg=PALETTE["text_secondary"],
            font=("Segoe UI", 8, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(2, 4))

        console_frame = tk.Frame(prog_body, bg=PALETTE["console_bg"])
        console_frame.pack(fill="both", expand=True)

        self.log_text = tk.Text(
            console_frame,
            height=13,
            bg=PALETTE["console_bg"],
            fg=PALETTE["console_fg"],
            font=("Consolas", 8),
            wrap="word",
            relief="flat",
            padx=8,
            pady=6,
            state="disabled",
        )
        log_scroll = ttk.Scrollbar(console_frame, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=log_scroll.set)
        self.log_text.pack(side="left", fill="both", expand=True)
        log_scroll.pack(side="right", fill="y")

        # F. COMPLETION PANEL
        comp_body = self._create_card(right_col, "F. COMPLETION, INTEGRITY & REPORTS")
        comp_body.master.pack(fill="x")
        comp_body.columnconfigure(1, weight=1)
        comp_body.columnconfigure(3, weight=1)

        self.comp_status_var = tk.StringVar(value="Pending Acquisition")
        self.comp_files_var = tk.StringVar(value="0")
        self.comp_size_var = tk.StringVar(value="0 B")
        self.comp_hash_var = tk.StringVar(value="Not Verified")

        ttk.Label(comp_body, text="Collection Status:", style="FieldLabel.TLabel").grid(
            row=0, column=0, sticky="w", pady=3, padx=(0, 8)
        )
        ttk.Label(comp_body, textvariable=self.comp_status_var, style="FieldValue.TLabel").grid(
            row=0, column=1, sticky="w", pady=3
        )
        ttk.Label(comp_body, text="Total Files Collected:", style="FieldLabel.TLabel").grid(
            row=0, column=2, sticky="w", pady=3, padx=(12, 8)
        )
        ttk.Label(comp_body, textvariable=self.comp_files_var, style="FieldValue.TLabel").grid(
            row=0, column=3, sticky="w", pady=3
        )

        ttk.Label(comp_body, text="Total Collection Size:", style="FieldLabel.TLabel").grid(
            row=1, column=0, sticky="w", pady=3, padx=(0, 8)
        )
        ttk.Label(comp_body, textvariable=self.comp_size_var, style="FieldValue.TLabel").grid(
            row=1, column=1, sticky="w", pady=3
        )
        ttk.Label(comp_body, text="SHA-256 Verification:", style="FieldLabel.TLabel").grid(
            row=1, column=2, sticky="w", pady=3, padx=(12, 8)
        )
        self.hash_badge = tk.Label(
            comp_body,
            textvariable=self.comp_hash_var,
            bg=PALETTE["neutral_bg"],
            fg=PALETTE["neutral_fg"],
            font=("Segoe UI", 8, "bold"),
            padx=8,
            pady=2,
        )
        self.hash_badge.grid(row=1, column=3, sticky="w", pady=3)

        action_bar = tk.Frame(comp_body, bg=PALETTE["bg_card"])
        action_bar.grid(row=2, column=0, columnspan=4, sticky="ew", pady=(10, 0))

        self.open_folder_btn = ttk.Button(
            action_bar,
            text="Open Evidence Folder",
            style="Secondary.TButton",
            command=self.open_evidence_folder,
            state="disabled",
        )
        self.open_folder_btn.pack(side="left", padx=(0, 8))

        self.verify_btn = ttk.Button(
            action_bar,
            text="Verify SHA-256",
            style="Secondary.TButton",
            command=self.verify_hashes,
        )
        self.verify_btn.pack(side="left", padx=(0, 8))

        self.report_btn = ttk.Button(
            action_bar,
            text="Generate Report",
            style="Primary.TButton",
            command=self.generate_collection_report,
            state="disabled",
        )
        self.report_btn.pack(side="right")

        self._append_log("ForenLog initialized. Ready for authorized forensic acquisition.")
        if not self.system_info.admin_status:
            self._append_log(f"NOTICE: {ELEVATION_INSTRUCTIONS}")

    def _populate_system_info(self) -> None:
        """Display collected system metadata in Panel B."""
        info = self.system_info
        self.sys_vars["computer_name"].set(info.computer_name)
        self.sys_vars["windows_edition"].set(info.windows_edition)
        self.sys_vars["windows_version"].set(info.windows_version)
        self.sys_vars["architecture"].set(info.architecture)
        self.sys_vars["username"].set(info.username)
        self.sys_vars["collection_datetime"].set(info.collection_datetime)

        if info.admin_status:
            self.admin_badge.configure(
                text=info.admin_status_text,
                bg=PALETTE["success_bg"],
                fg=PALETTE["success_fg"],
            )
        else:
            self.admin_badge.configure(
                text=info.admin_status_text,
                bg=PALETTE["warn_bg"],
                fg=PALETTE["warn_fg"],
            )

    def _start_clock(self) -> None:
        """Update the header clock once per second."""
        self.clock_var.set(datetime.now().strftime("%Y-%m-%d  %H:%M:%S"))
        self.root.after(1000, self._start_clock)

    def _append_log(self, message: str) -> None:
        """Append a timestamped line to the activity console."""
        ts = datetime.now().strftime("%H:%M:%S")
        self.log_text.configure(state="normal")
        self.log_text.insert("end", f"[{ts}] {message}\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def refresh_usb_drives(self) -> None:
        """Scan for connected removable USB drives and update Panel C."""
        self.usb_drives = detect_usb_drives()
        running_drive = get_running_drive_root()

        if self.usb_drives:
            labels = [d.display_label for d in self.usb_drives]
            self.usb_combo["values"] = labels
            selected_idx = 0
            if running_drive:
                for idx, drv in enumerate(self.usb_drives):
                    if drv.drive_letter.upper() == running_drive.upper():
                        selected_idx = idx
                        break
            self.usb_combo.current(selected_idx)
            self._apply_usb_drive(self.usb_drives[selected_idx])
            self._append_log(f"Detected {len(self.usb_drives)} removable USB drive(s).")
        else:
            self.usb_combo["values"] = ["No removable USB drives detected"]
            self.usb_combo.current(0)
            self.selected_destination_path = None
            self.usb_letter_var.set("None detected")
            self.usb_label_var.set("-")
            self.usb_space_var.set("-")
            self.usb_status_var.set(
                "No USB pen drive detected. Insert a USB drive and click Refresh (or Browse for lab path)."
            )
            self.usb_status_label.configure(bg=PALETTE["warn_bg"], fg=PALETTE["warn_fg"])

    def _on_usb_selected(self, _event: object) -> None:
        """Handle selection change in the USB drive combobox."""
        idx = self.usb_combo.current()
        if 0 <= idx < len(self.usb_drives):
            self._apply_usb_drive(self.usb_drives[idx])

    def _apply_usb_drive(self, drive: USBDriveInfo) -> None:
        """Display metadata and validation status for the selected USB drive."""
        self.selected_destination_path = drive.drive_letter
        self.usb_letter_var.set(drive.drive_letter)
        self.usb_label_var.set(f"{drive.volume_label} ({drive.file_system})")
        self.usb_space_var.set(f"{drive.free_space_human} free / {drive.total_space_human} total")
        self.usb_status_var.set(drive.status_message)
        if drive.is_writable and drive.free_bytes >= MIN_REQUIRED_FREE_BYTES:
            self.usb_status_label.configure(bg=PALETTE["success_bg"], fg=PALETTE["success_fg"])
        else:
            self.usb_status_label.configure(bg=PALETTE["error_bg"], fg=PALETTE["error_fg"])

    def _browse_custom_destination(self) -> None:
        """Allow selecting a custom folder or drive (useful for mounted drives or lab testing)."""
        chosen = filedialog.askdirectory(title="Select Evidence Destination Folder / USB Root")
        if not chosen:
            return
        dest = Path(chosen)
        valid, msg = validate_usb_destination(dest, required_bytes=MIN_REQUIRED_FREE_BYTES)
        drive, _ = os.path.splitdrive(str(dest.resolve()))
        self.selected_destination_path = str(dest)
        self.usb_letter_var.set(drive or str(dest))
        self.usb_label_var.set(f"Custom Folder ({dest.name or dest})")
        try:
            import shutil

            usage = shutil.disk_usage(dest)
            self.usb_space_var.set(f"{format_bytes(usage.free)} free / {format_bytes(usage.total)} total")
        except OSError:
            self.usb_space_var.set("Unknown")

        self.usb_status_var.set(msg)
        if valid:
            self.usb_status_label.configure(bg=PALETTE["success_bg"], fg=PALETTE["success_fg"])
        else:
            self.usb_status_label.configure(bg=PALETTE["error_bg"], fg=PALETTE["error_fg"])
        self._append_log(f"Selected destination: {dest} -> {msg}")

    def select_all_channels(self) -> None:
        for var in self.channel_vars.values():
            var.set(True)

    def deselect_all_channels(self) -> None:
        for var in self.channel_vars.values():
            var.set(False)

    def _get_selected_channels(self) -> List[EventChannelConfig]:
        return [ch for ch in EVENT_CHANNELS if self.channel_vars[ch.key].get()]

    def _set_collecting_state(self, collecting: bool) -> None:
        self._is_collecting = collecting
        state_idle = "disabled" if collecting else "normal"
        self.start_btn.configure(state=state_idle)
        self.select_all_btn.configure(state=state_idle)
        self.deselect_all_btn.configure(state=state_idle)
        self.refresh_btn.configure(state=state_idle)
        self.browse_btn.configure(state=state_idle)
        self.cancel_btn.configure(state="normal" if collecting else "disabled")

    def start_collection(self) -> None:
        """Validate inputs and launch log collection in a background thread."""
        if self._is_collecting:
            return

        if not self.selected_destination_path:
            messagebox.showwarning(
                "USB Destination Required",
                "Please connect a removable USB drive (or select a destination) before starting collection.",
            )
            return

        valid, msg = validate_usb_destination(self.selected_destination_path)
        if not valid:
            messagebox.showerror("Invalid Destination", msg)
            return

        selected_channels = self._get_selected_channels()
        if not selected_channels:
            messagebox.showwarning(
                "No Event Logs Selected",
                "Please select at least one Windows Event Log channel to collect.",
            )
            return

        if any(ch.requires_admin for ch in selected_channels) and not self.system_info.admin_status:
            proceed = messagebox.askyesno(
                "Administrator Privileges Recommended",
                "Security.evtx is selected, but ForenLog is not running as Administrator.\n\n"
                f"{ELEVATION_INSTRUCTIONS}\n\n"
                "Do you want to continue collecting the remaining accessible logs anyway?",
            )
            if not proceed:
                return

        self.system_info = collect_system_info()
        self._populate_system_info()

        self._current_summary = None
        self._current_verification = None
        self.progress_var.set(0.0)
        self.status_var.set("Collecting...")
        self.success_list_var.set("0 collected")
        self.failed_list_var.set("0 failed")
        self.comp_status_var.set("In Progress...")
        self.comp_files_var.set("0")
        self.comp_size_var.set("0 B")
        self.comp_hash_var.set("Pending")
        self.hash_badge.configure(bg=PALETTE["neutral_bg"], fg=PALETTE["neutral_fg"])
        self.open_folder_btn.configure(state="disabled")
        self.report_btn.configure(state="disabled")

        self._cancel_event = threading.Event()
        self._set_collecting_state(True)
        dest_root = self.selected_destination_path
        self._append_log(f"Starting acquisition to {dest_root} ({len(selected_channels)} channels)...")

        def worker() -> None:
            collector = LogCollector()
            succeeded_names: List[str] = []
            failed_names: List[str] = []

            def on_progress(
                activity_msg: str,
                completed_count: int,
                total_count: int,
                item_result: Optional[LogCollectionItemResult],
            ) -> None:
                if item_result is not None:
                    if item_result.status == STATUS_SUCCESS:
                        succeeded_names.append(item_result.output_filename)
                    elif item_result.status == STATUS_FAILED:
                        failed_names.append(item_result.output_filename)
                self._event_queue.put(
                    (
                        "progress",
                        {
                            "activity": activity_msg,
                            "completed": completed_count,
                            "total": total_count,
                            "item": item_result,
                            "succeeded": list(succeeded_names),
                            "failed": list(failed_names),
                        },
                    )
                )

            try:
                summary = collector.collect(
                    usb_root=dest_root,
                    channels=selected_channels,
                    cancel_event=self._cancel_event,
                    progress_callback=on_progress,
                    sys_info=self.system_info,
                )
                self._event_queue.put(("done", summary))
            except Exception as exc:
                self._event_queue.put(("error", str(exc)))

        self._worker_thread = threading.Thread(target=worker, daemon=True)
        self._worker_thread.start()

    def cancel_collection(self) -> None:
        """Signal the background worker thread to stop gracefully."""
        if self._cancel_event and not self._cancel_event.is_set():
            self._cancel_event.set()
            self.activity_var.set("Cancelling collection gracefully...")
            self.cancel_btn.configure(state="disabled")
            self._append_log("Cancellation requested by investigator.")

    def _poll_worker_queue(self) -> None:
        """Process background worker events safely on the Tkinter UI thread."""
        try:
            while True:
                kind, payload = self._event_queue.get_nowait()
                if kind == "progress":
                    self._handle_progress_event(payload)
                elif kind == "done":
                    self._handle_done_event(payload)
                elif kind == "error":
                    self._handle_error_event(payload)
        except queue.Empty:
            pass
        finally:
            self.root.after(100, self._poll_worker_queue)

    def _handle_progress_event(self, payload: dict) -> None:
        total = max(int(payload["total"]), 1)
        completed = int(payload["completed"])
        pct = min(100.0, (completed / total) * 100.0)
        self.progress_var.set(pct)
        self.activity_var.set(payload["activity"])

        succ = payload["succeeded"]
        fail = payload["failed"]
        self.success_list_var.set(
            f"{len(succ)}: {', '.join(succ)}" if succ else "0 collected"
        )
        self.failed_list_var.set(
            f"{len(fail)}: {', '.join(fail)}" if fail else "0 failed"
        )

        item: Optional[LogCollectionItemResult] = payload.get("item")
        if item is not None:
            if item.status == STATUS_SUCCESS:
                self._append_log(
                    f"[OK] {item.output_filename} | {format_bytes(item.file_size)} | SHA-256: {item.sha256}"
                )
            elif item.status == STATUS_CANCELLED:
                self._append_log(f"[CANCELLED] {item.output_filename}: {item.error_message}")
            else:
                self._append_log(f"[FAILED] {item.output_filename}: {item.error_message}")

    def _handle_done_event(self, summary: CollectionSummary) -> None:
        self._set_collecting_state(False)
        self._current_summary = summary
        self._current_verification = summary.verification_summary
        self.progress_var.set(100.0 if not summary.cancelled else self.progress_var.get())

        succ_names = [r.output_filename for r in summary.results if r.status == STATUS_SUCCESS]
        fail_names = [r.output_filename for r in summary.results if r.status == STATUS_FAILED]
        self.success_list_var.set(
            f"{len(succ_names)}: {', '.join(succ_names)}" if succ_names else "0 collected"
        )
        self.failed_list_var.set(
            f"{len(fail_names)}: {', '.join(fail_names)}" if fail_names else "0 failed"
        )

        if summary.cancelled:
            status_text = "Collection Cancelled"
        elif summary.total_failed > 0 and summary.total_collected > 0:
            status_text = "Completed with Warnings"
        elif summary.total_failed > 0 and summary.total_collected == 0:
            status_text = "Collection Failed"
        else:
            status_text = "Collection Completed"

        self.status_var.set(status_text)
        self.activity_var.set(f"Case {summary.case_dir.case_id} finished.")
        self.comp_status_var.set(status_text)
        self.comp_files_var.set(str(summary.total_collected))
        self.comp_size_var.set(format_bytes(summary.total_bytes))

        self._update_verification_badge(summary.verification_summary)
        self.open_folder_btn.configure(state="normal")
        self.report_btn.configure(state="normal")

        # Automatically generate initial TXT & CSV reports on completion
        self._write_reports(show_popup=False)
        self._append_log(f"Case folder created: {summary.case_dir.case_root}")
        self._append_log(f"Acquisition finished: {status_text}.")

    def _handle_error_event(self, error_msg: str) -> None:
        self._set_collecting_state(False)
        self.status_var.set("Error")
        self.comp_status_var.set("Collection Failed")
        self.activity_var.set("Acquisition aborted due to error.")
        self._append_log(f"[ERROR] {error_msg}")
        messagebox.showerror("Collection Error", error_msg)

    def _update_verification_badge(self, verif: Optional[VerificationSummary]) -> None:
        if verif is None:
            self.comp_hash_var.set("No Files to Verify")
            self.hash_badge.configure(bg=PALETTE["neutral_bg"], fg=PALETTE["neutral_fg"])
            return
        self.comp_hash_var.set(f"{verif.overall_status} ({verif.matched}/{verif.total_files})")
        if verif.overall_status == STATUS_HASH_MATCH:
            self.hash_badge.configure(bg=PALETTE["success_bg"], fg=PALETTE["success_fg"])
        elif verif.overall_status == STATUS_HASH_MISMATCH:
            self.hash_badge.configure(bg=PALETTE["error_bg"], fg=PALETTE["error_fg"])
        else:
            self.hash_badge.configure(bg=PALETTE["warn_bg"], fg=PALETTE["warn_fg"])

    def verify_hashes(self) -> None:
        """Recalculate SHA-256 hashes against the current or user-selected manifest."""
        if self._current_summary and self._current_summary.manifest_path:
            manifest_path = self._current_summary.manifest_path
            case_root = self._current_summary.case_dir.case_root
        else:
            chosen = filedialog.askopenfilename(
                title="Select SHA256_Manifest.txt to Verify",
                filetypes=[("SHA-256 Manifest", "SHA256_Manifest.txt"), ("Text Files", "*.txt")],
            )
            if not chosen:
                return
            manifest_path = Path(chosen)
            case_root = manifest_path.parent.parent

        summary = verify_manifest(manifest_path, case_root)
        self._current_verification = summary
        self._update_verification_badge(summary)

        self._append_log(
            f"SHA-256 Verification -> {summary.overall_status} "
            f"(Matched={summary.matched}, Mismatched={summary.mismatched}, Failed={summary.failed})"
        )
        for item in summary.items:
            self._append_log(f"  * {item.filename}: {item.status} - {item.message}")

        messagebox.showinfo(
            "SHA-256 Verification Result",
            f"Overall Status: {summary.overall_status}\n"
            f"Matched: {summary.matched} | Mismatched: {summary.mismatched} | Failed: {summary.failed}\n\n"
            f"{summary.note}",
        )

    def _write_reports(self, show_popup: bool = True) -> None:
        if not self._current_summary:
            return
        metadata = ReportMetadata(
            examiner_name=self.examiner_var.get(),
            collection_summary=self._current_summary,
            verification_summary=self._current_verification,
        )
        txt_path, csv_path = generate_reports(metadata)
        self._append_log(f"Generated forensic reports: {txt_path.name}, {csv_path.name}")
        if show_popup:
            messagebox.showinfo(
                "Reports Generated",
                f"Forensic reports saved successfully:\n\nTXT: {txt_path}\nCSV: {csv_path}",
            )

    def generate_collection_report(self) -> None:
        """Generate (or regenerate with updated Examiner Name) TXT and CSV reports."""
        if not self._current_summary:
            messagebox.showwarning("No Acquisition Data", "Run an acquisition before generating reports.")
            return
        self._write_reports(show_popup=True)

    def open_evidence_folder(self) -> None:
        """Open the current case evidence directory in Windows Explorer."""
        if not self._current_summary:
            return
        folder = self._current_summary.case_dir.case_root
        if sys.platform.startswith("win"):
            os.startfile(str(folder))  # type: ignore[attr-defined]
        else:
            messagebox.showinfo("Evidence Folder", f"Evidence located at:\n{folder}")
