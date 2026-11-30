import ctypes
import sys
import threading
import tkinter as tk
import traceback
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext, ttk

from cve_tool.excel_parser import verify_excel_cves
from cve_tool.pdf_parser import verify_pdf_cves
from cve_tool.processor import (
    export_rows,
    process_excel_file,
    process_folder,
    process_pdf_file,
    verify_export_rows,
)


def enable_high_dpi_awareness() -> None:
    """Enable Windows High-DPI awareness so Tkinter renders at native crisp display resolution."""
    if sys.platform == "win32":
        try:
            # Try Per-Monitor DPI aware (2)
            ctypes.windll.shcore.SetProcessDpiAwareness(2)
        except Exception:
            try:
                # Fallback to System DPI aware (1)
                ctypes.windll.shcore.SetProcessDpiAwareness(1)
            except Exception:
                try:
                    ctypes.windll.user32.SetProcessDPIAware()
                except Exception:
                    pass


# -----------------------------------------------------------------------------
# Design Palette - Modern Enterprise Navy Theme
# -----------------------------------------------------------------------------
PALETTE = {
    "bg_root": "#0A0F1D",          # Deep midnight navy
    "card_bg": "#131C31",          # Elevated navy card surface
    "card_border": "#212E4E",      # Subtle card divider/border
    "header_bg": "#0D1527",        # Darker top header navy
    "accent_primary": "#2563EB",   # Vibrant royal blue
    "accent_hover": "#3B82F6",     # Hover royal blue
    "accent_active": "#1D4ED8",    # Active click blue
    "accent_cyan": "#38BDF8",      # Highlight / badge cyan
    "accent_green": "#34D399",     # Success emerald green
    "accent_amber": "#FBBF24",     # Warning amber
    "accent_red": "#F87171",       # Error red
    "btn_secondary_bg": "#1E293B", # Secondary action background
    "btn_secondary_hover": "#334155",
    "btn_secondary_border": "#334155",
    "input_bg": "#0B1220",         # Dark input box background
    "input_fg": "#F8FAFC",         # Input text color
    "input_border": "#2A3B5C",     # Input border
    "text_primary": "#F8FAFC",     # Bright off-white heading & label
    "text_secondary": "#94A3B8",   # Soft slate description
    "text_muted": "#64748B",       # Muted helper text
    "log_bg": "#070B14",           # Terminal log dark background
    "log_fg": "#E2E8F0",           # Terminal normal text
}


class HoverButton(tk.Button):
    """Modern flat button with smooth hover and active state transitions."""
    def __init__(
        self,
        master,
        bg_color=PALETTE["accent_primary"],
        hover_color=PALETTE["accent_hover"],
        active_color=PALETTE["accent_active"],
        text_color="#FFFFFF",
        font=("Segoe UI", 10, "bold"),
        padx=14,
        pady=7,
        cursor="hand2",
        **kwargs
    ):
        self.normal_bg = bg_color
        self.hover_bg = hover_color
        self.active_bg = active_color
        self.text_color = text_color

        super().__init__(
            master,
            bg=self.normal_bg,
            fg=self.text_color,
            activebackground=self.active_bg,
            activeforeground=self.text_color,
            relief="flat",
            borderwidth=0,
            highlightthickness=0,
            font=font,
            padx=padx,
            pady=pady,
            cursor=cursor,
            **kwargs
        )
        self.bind("<Enter>", self._on_enter)
        self.bind("<Leave>", self._on_leave)

    def _on_enter(self, _event=None):
        if self["state"] != "disabled":
            self.configure(bg=self.hover_bg)

    def _on_leave(self, _event=None):
        if self["state"] != "disabled":
            self.configure(bg=self.normal_bg)


class CVEExtractorApp(tk.Tk):
    def __init__(self) -> None:
        enable_high_dpi_awareness()
        super().__init__()
        self.title("CVE Report Extractor")
        self.geometry("1080x840")
        self.minsize(980, 720)
        self.configure(bg=PALETTE["bg_root"])

        self.mode_var = tk.StringVar(value="pdf")
        self.input_path_var = tk.StringVar()
        self.output_path_var = tk.StringVar()
        self.status_text_var = tk.StringVar(value="Ready to extract.")
        self._is_extracting = False

        # Keep unexpected Tk callbacks visible in the log
        self.report_callback_exception = self._report_callback_exception

        self._configure_styles()
        self._build_ui()

    def _configure_styles(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")

        # Configure default ttk components to match navy palette
        style.configure("Navy.TFrame", background=PALETTE["bg_root"])
        style.configure("Card.TFrame", background=PALETTE["card_bg"])
        style.configure("Header.TFrame", background=PALETTE["header_bg"])

    def _build_ui(self) -> None:
        # Main vertical container with uniform padding
        main_container = tk.Frame(self, bg=PALETTE["bg_root"])
        main_container.pack(fill="both", expand=True, padx=20, pady=(16, 12))

        # ---------------------------------------------------------------------
        # 1. Header Banner
        # ---------------------------------------------------------------------
        header_card = tk.Frame(
            main_container,
            bg=PALETTE["card_bg"],
            highlightbackground=PALETTE["card_border"],
            highlightthickness=1,
            padx=18,
            pady=14,
        )
        header_card.pack(fill="x", pady=(0, 12))

        header_top_row = tk.Frame(header_card, bg=PALETTE["card_bg"])
        header_top_row.pack(fill="x")

        title_label = tk.Label(
            header_top_row,
            text="🛡️  CVE Report Extractor",
            font=("Segoe UI", 15, "bold"),
            fg=PALETTE["text_primary"],
            bg=PALETTE["card_bg"],
        )
        title_label.pack(side="left")

        subtitle_label = tk.Label(
            header_card,
            text="Automated extraction and verification of Report ID, Vendor, and CVE IDs from PDF and Excel files",
            font=("Segoe UI", 9),
            fg=PALETTE["text_secondary"],
            bg=PALETTE["card_bg"],
        )
        subtitle_label.pack(anchor="w", pady=(4, 0))

        # ---------------------------------------------------------------------
        # 2. Mode Selection Section
        # ---------------------------------------------------------------------
        mode_card, mode_content = self._create_card(main_container, title="1. SELECT INPUT MODE")
        mode_card.pack(fill="x", pady=(0, 12))

        self.mode_radio_frames = {}
        modes = [
            (
                "pdf",
                "Single PDF Report",
                "Extract Report ID, Vendor from Title, and Vulnerabilities Exploited table",
                "📄",
            ),
            (
                "excel",
                "Single Excel Sheet",
                "Extract and parse all rows directly from the 'CVE ID' column",
                "📊",
            ),
            (
                "folder",
                "Folder Batch Scanner",
                "Recursively scan PDFs, using companion Excel sheets named in Vulnerabilities Exploited",
                "📁",
            ),
        ]

        for val, title, desc, icon in modes:
            r_frame = tk.Frame(
                mode_content,
                bg=PALETTE["card_bg"],
                highlightthickness=1,
                highlightbackground=PALETTE["card_border"],
                cursor="hand2",
                padx=12,
                pady=7,
            )
            r_frame.pack(fill="x", pady=3)
            self.mode_radio_frames[val] = r_frame

            # Radio button
            rb = tk.Radiobutton(
                r_frame,
                text=f"{icon}  {title}",
                value=val,
                variable=self.mode_var,
                command=self._on_mode_change,
                bg=PALETTE["card_bg"],
                fg=PALETTE["text_primary"],
                activebackground=PALETTE["card_bg"],
                activeforeground=PALETTE["accent_cyan"],
                selectcolor=PALETTE["input_bg"],
                font=("Segoe UI", 10, "bold"),
                cursor="hand2",
                highlightthickness=0,
                bd=0,
            )
            rb.pack(side="left", padx=(0, 10))

            desc_label = tk.Label(
                r_frame,
                text=f"— {desc}",
                font=("Segoe UI", 9),
                fg=PALETTE["text_secondary"],
                bg=PALETTE["card_bg"],
            )
            desc_label.pack(side="left")

            # Click anywhere in row to select
            for widget in (r_frame, desc_label):
                widget.bind("<Button-1>", lambda e, v=val: self._select_mode(v))

        # ---------------------------------------------------------------------
        # 3. Input / Output File Configuration Card
        # ---------------------------------------------------------------------
        io_card, io_content = self._create_card(main_container, title="2. CONFIGURE FILE PATHS")
        io_card.pack(fill="x", pady=(0, 12))

        # Input Row
        self.input_label = tk.Label(
            io_content,
            text="Selected PDF File:",
            font=("Segoe UI", 9, "bold"),
            fg=PALETTE["text_secondary"],
            bg=PALETTE["card_bg"],
            width=18,
            anchor="w",
        )
        self.input_label.grid(row=0, column=0, sticky="w", padx=(0, 10), pady=6)

        input_entry_frame = tk.Frame(
            io_content,
            bg=PALETTE["input_bg"],
            highlightbackground=PALETTE["input_border"],
            highlightthickness=1,
        )
        input_entry_frame.grid(row=0, column=1, sticky="ew", padx=(0, 10), pady=6)

        self.input_entry = tk.Entry(
            input_entry_frame,
            textvariable=self.input_path_var,
            bg=PALETTE["input_bg"],
            fg=PALETTE["input_fg"],
            insertbackground=PALETTE["accent_cyan"],
            font=("Segoe UI", 10),
            relief="flat",
            bd=0,
        )
        self.input_entry.pack(fill="x", padx=10, pady=7)

        input_btn = HoverButton(
            io_content,
            text="Browse…",
            command=self._browse_input,
            bg_color=PALETTE["btn_secondary_bg"],
            hover_color=PALETTE["btn_secondary_hover"],
            active_color="#0F172A",
            text_color=PALETTE["text_primary"],
            font=("Segoe UI", 9, "bold"),
            padx=14,
            pady=5,
        )
        input_btn.grid(row=0, column=2, sticky="e", pady=6)

        # Output Row
        output_label = tk.Label(
            io_content,
            text="Export Destination:",
            font=("Segoe UI", 9, "bold"),
            fg=PALETTE["text_secondary"],
            bg=PALETTE["card_bg"],
            width=18,
            anchor="w",
        )
        output_label.grid(row=1, column=0, sticky="w", padx=(0, 10), pady=6)

        output_entry_frame = tk.Frame(
            io_content,
            bg=PALETTE["input_bg"],
            highlightbackground=PALETTE["input_border"],
            highlightthickness=1,
        )
        output_entry_frame.grid(row=1, column=1, sticky="ew", padx=(0, 10), pady=6)

        self.output_entry = tk.Entry(
            output_entry_frame,
            textvariable=self.output_path_var,
            bg=PALETTE["input_bg"],
            fg=PALETTE["input_fg"],
            insertbackground=PALETTE["accent_cyan"],
            font=("Segoe UI", 10),
            relief="flat",
            bd=0,
        )
        self.output_entry.pack(fill="x", padx=10, pady=7)

        output_btn = HoverButton(
            io_content,
            text="Browse…",
            command=self._browse_output,
            bg_color=PALETTE["btn_secondary_bg"],
            hover_color=PALETTE["btn_secondary_hover"],
            active_color="#0F172A",
            text_color=PALETTE["text_primary"],
            font=("Segoe UI", 9, "bold"),
            padx=14,
            pady=5,
        )
        output_btn.grid(row=1, column=2, sticky="e", pady=6)

        io_content.columnconfigure(1, weight=1)

        # ---------------------------------------------------------------------
        # 4. Action Controls Bar
        # ---------------------------------------------------------------------
        action_bar = tk.Frame(main_container, bg=PALETTE["bg_root"])
        action_bar.pack(fill="x", pady=(0, 12))

        self.extract_btn = HoverButton(
            action_bar,
            text="⚡  Start Extraction",
            command=self._run_extraction,
            bg_color=PALETTE["accent_primary"],
            hover_color=PALETTE["accent_hover"],
            active_color=PALETTE["accent_active"],
            font=("Segoe UI", 11, "bold"),
            padx=22,
            pady=9,
        )
        self.extract_btn.pack(side="left")

        clear_btn = HoverButton(
            action_bar,
            text="🧹 Clear Log",
            command=self._clear_log,
            bg_color="#1E293B",
            hover_color="#334155",
            active_color="#0F172A",
            text_color=PALETTE["text_secondary"],
            font=("Segoe UI", 9),
            padx=14,
            pady=8,
        )
        clear_btn.pack(side="left", padx=(10, 0))

        # Status badge in action bar
        self.status_badge = tk.Label(
            action_bar,
            textvariable=self.status_text_var,
            font=("Segoe UI", 9, "italic"),
            fg=PALETTE["accent_cyan"],
            bg=PALETTE["bg_root"],
        )
        self.status_badge.pack(side="right", padx=(0, 5))

        # ---------------------------------------------------------------------
        # 5. Execution Log Terminal Console
        # ---------------------------------------------------------------------
        log_card, log_content = self._create_card(main_container, title="3. EXECUTION LOG & VALIDATION CONSOLE")
        log_card.pack(fill="both", expand=True, pady=(0, 10))

        log_container = tk.Frame(
            log_content,
            bg=PALETTE["log_bg"],
            highlightbackground=PALETTE["card_border"],
            highlightthickness=1,
        )
        log_container.pack(fill="both", expand=True, padx=2, pady=(4, 2))

        self.log_text = scrolledtext.ScrolledText(
            log_container,
            height=10,
            wrap="word",
            bg=PALETTE["log_bg"],
            fg=PALETTE["log_fg"],
            insertbackground=PALETTE["accent_cyan"],
            relief="flat",
            bd=0,
            padx=12,
            pady=10,
            font=("Consolas", 10),
        )
        self.log_text.pack(fill="both", expand=True)

        # Configure color tags for rich log highlighting
        self.log_text.tag_config("info", foreground=PALETTE["accent_cyan"])
        self.log_text.tag_config("success", foreground=PALETTE["accent_green"])
        self.log_text.tag_config("warning", foreground=PALETTE["accent_amber"])
        self.log_text.tag_config("error", foreground=PALETTE["accent_red"])
        self.log_text.tag_config("header", foreground="#FFFFFF", font=("Consolas", 10, "bold"))
        self.log_text.tag_config("normal", foreground=PALETTE["log_fg"])

        # Initial Welcome Message in Log
        self._log("System initialized. Select an input mode and file to begin.", tag="info")

        # ---------------------------------------------------------------------
        # 6. Status Footer
        # ---------------------------------------------------------------------
        footer_frame = tk.Frame(main_container, bg=PALETTE["bg_root"])
        footer_frame.pack(fill="x")

        footer_left = tk.Label(
            footer_frame,
            text="Security Reports Tool",
            font=("Segoe UI", 8),
            fg=PALETTE["text_muted"],
            bg=PALETTE["bg_root"],
        )
        footer_left.pack(side="left")

        footer_right = tk.Label(
            footer_frame,
            text="Ready",
            font=("Segoe UI", 8),
            fg=PALETTE["text_muted"],
            bg=PALETTE["bg_root"],
        )
        footer_right.pack(side="right")

        self._highlight_active_mode()

    def _create_card(self, parent: tk.Widget, title: str) -> tuple[tk.Frame, tk.Frame]:
        """Create a stylized Navy Card with a header and inner content container."""
        card = tk.Frame(
            parent,
            bg=PALETTE["card_bg"],
            highlightbackground=PALETTE["card_border"],
            highlightthickness=1,
            padx=16,
            pady=12,
        )

        title_label = tk.Label(
            card,
            text=title,
            font=("Segoe UI", 9, "bold"),
            fg=PALETTE["accent_cyan"],
            bg=PALETTE["card_bg"],
        )
        title_label.pack(anchor="w", pady=(0, 10))

        content_frame = tk.Frame(card, bg=PALETTE["card_bg"])
        content_frame.pack(fill="both", expand=True)

        return card, content_frame

    def _select_mode(self, val: str) -> None:
        self.mode_var.set(val)
        self._on_mode_change()

    def _highlight_active_mode(self) -> None:
        current = self.mode_var.get()
        for mode_key, frame in self.mode_radio_frames.items():
            if mode_key == current:
                frame.configure(
                    highlightbackground=PALETTE["accent_primary"],
                    highlightthickness=1,
                    bg="#18233D",
                )
            else:
                frame.configure(
                    highlightbackground=PALETTE["card_border"],
                    highlightthickness=1,
                    bg=PALETTE["card_bg"],
                )

    def _on_mode_change(self) -> None:
        labels = {
            "pdf": "Selected PDF File:",
            "excel": "Selected Excel File:",
            "folder": "Selected Folder:",
        }
        self.input_label.configure(text=labels[self.mode_var.get()])
        self.input_path_var.set("")
        self._highlight_active_mode()
        self.status_text_var.set(f"Mode switched to: {self.mode_var.get().upper()}")

    def _browse_input(self) -> None:
        mode = self.mode_var.get()
        if mode == "pdf":
            path = filedialog.askopenfilename(
                title="Select PDF Report",
                filetypes=[("PDF files", "*.pdf"), ("All files", "*.*")],
            )
        elif mode == "excel":
            path = filedialog.askopenfilename(
                title="Select Excel Sheet",
                filetypes=[
                    ("Excel files", "*.xlsx *.xls *.xlsm"),
                    ("All files", "*.*"),
                ],
            )
        else:
            path = filedialog.askdirectory(title="Select Reports Folder")

        if path:
            self.input_path_var.set(path)
            self.status_text_var.set("Input path selected.")

    def _browse_output(self) -> None:
        path = filedialog.asksaveasfilename(
            title="Save CVE Export",
            defaultextension=".xlsx",
            filetypes=[
                ("Excel workbook", "*.xlsx"),
                ("CSV file", "*.csv"),
                ("All files", "*.*"),
            ],
        )
        if path:
            self.output_path_var.set(path)
            self.status_text_var.set("Output path selected.")

    def _clear_log(self) -> None:
        self.log_text.delete("1.0", "end")
        self.status_text_var.set("Log cleared.")

    def _log(self, message: str, tag: str | None = None) -> None:
        # Determine automatic tag if not provided
        if not tag:
            lower = message.lower()
            if "error" in lower or "failed" in lower or "exception" in lower:
                tag = "error"
            elif "warning" in lower:
                tag = "warning"
            elif (
                "saved export" in lower
                or "passed" in lower
                or "done" in lower
                or "successfully" in lower
            ):
                tag = "success"
            elif (
                "processed" in lower
                or "extracted" in lower
                or "total rows" in lower
                or "system" in lower
            ):
                tag = "info"
            else:
                tag = "normal"

        self.log_text.insert("end", message + "\n", tag)
        self.log_text.see("end")

    def _report_callback_exception(
        self,
        exc_type: type[BaseException],
        exc_value: BaseException,
        exc_traceback,
    ) -> None:
        details = "".join(traceback.format_exception(exc_type, exc_value, exc_traceback))
        self._log("Unexpected error:\n" + details, tag="error")
        self.status_text_var.set("⚠️ Unexpected error encountered.")
        messagebox.showerror(
            "Unexpected error",
            "The extraction could not continue. The Log now contains the details.",
        )

    def _run_extraction(self) -> None:
        input_path = self.input_path_var.get().strip()
        output_path = self.output_path_var.get().strip()
        mode = self.mode_var.get()

        if self._is_extracting:
            return

        if not input_path:
            messagebox.showerror("Missing input", "Please select an input file or folder.")
            return
        if not output_path:
            messagebox.showerror("Missing output", "Please choose an output file.")
            return

        input_obj = Path(input_path)
        output_obj = Path(output_path)

        self.log_text.delete("1.0", "end")
        self._log("▶ Starting CVE extraction process...", tag="info")
        self.status_text_var.set("Extracting CVE data in background...")
        self.update_idletasks()

        self._is_extracting = True
        self.extract_btn.configure(state="disabled")

        worker = threading.Thread(
            target=self._run_extraction_worker,
            args=(mode, input_obj, output_obj),
            daemon=True,
        )
        worker.start()

    def _run_extraction_worker(self, mode: str, input_obj: Path, output_obj: Path) -> None:
        logs: list[tuple[str, str | None]] = []

        source_validation_warning = False
        cve_info_map = {}

        try:
            if mode == "pdf":
                if not input_obj.is_file() or input_obj.suffix.lower() != ".pdf":
                    raise ValueError("Please select a valid PDF file.")
                rows, cve_info_map = process_pdf_file(input_obj)
                source_cves = [row.cve_id for row in rows if row.cve_id]
                logs.append((f"✔ Processed PDF: {input_obj.name}", "info"))
                logs.append((f"✔ Extracted {len(source_cves)} CVE row(s)", "info"))
            elif mode == "excel":
                if input_obj.suffix.lower() not in {".xlsx", ".xls", ".xlsm"}:
                    raise ValueError("Please select a valid Excel file.")
                rows = process_excel_file(input_obj)
                cve_info_map = {}
                source_cves = [row.cve_id for row in rows if row.cve_id]
                source_valid, checked_cves = verify_excel_cves(input_obj, source_cves)
                if not source_valid:
                    source_validation_warning = True
                    logs.append((
                        "⚠ Excel validation warning: "
                        f"expected {len(source_cves)} CVE(s), found {len(checked_cves)}.",
                        "warning",
                    ))
                logs.append((f"✔ Processed Excel: {input_obj.name}", "info"))
                logs.append((f"✔ Extracted {sum(1 for row in rows if row.cve_id)} CVE row(s)", "info"))
                logs.append((f"✔ Excel validation passed: {len(source_cves)} CVE(s) match source order", "success"))
            else:
                if not input_obj.is_dir():
                    raise ValueError("Please select a valid folder.")
                rows, messages, source_validation_passed, cve_info_map = process_folder(input_obj)
                for message in messages:
                    logs.append((message, None))
                logs.append((f"✔ Total rows exported: {len(rows)}", "info"))
                if not source_validation_passed:
                    source_validation_warning = True
                    logs.append((
                        "⚠ Source validation warnings found. Export will continue; "
                        "review the affected files in the Log.",
                        "warning",
                    ))

            export_rows(rows, output_obj, cve_info_map=cve_info_map)
            logs.append((f"✔ Saved export to: {output_obj}", "success"))
            export_valid, export_message = verify_export_rows(
                rows,
                output_obj,
                cve_info_map=cve_info_map,
            )
            logs.append((f"✔ {export_message}", "success" if export_valid else "error"))
            if not export_valid:
                raise RuntimeError("Result-sheet validation failed. Review the Log.")

            self.after(
                0,
                lambda: self._on_extraction_success(
                    logs=logs,
                    row_count=len(rows),
                    output_obj=output_obj,
                    source_validation_warning=source_validation_warning,
                ),
            )
        except Exception as exc:
            details = traceback.format_exc()
            self.after(
                0,
                lambda: self._on_extraction_error(
                    logs=logs,
                    error_text=str(exc),
                    details=details,
                ),
            )

    def _on_extraction_success(
        self,
        *,
        logs: list[tuple[str, str | None]],
        row_count: int,
        output_obj: Path,
        source_validation_warning: bool,
    ) -> None:
        for message, tag in logs:
            self._log(message, tag=tag)

        self._is_extracting = False
        self.extract_btn.configure(state="normal")

        if source_validation_warning:
            self.status_text_var.set("Completed with validation warnings.")
            messagebox.showwarning(
                "Exported with validation warnings",
                f"Exported {row_count} row(s) to:\n{output_obj}\n\n"
                "The result-sheet check passed. Review source warnings in the Log.",
            )
        else:
            self.status_text_var.set("Extraction completed successfully.")
            messagebox.showinfo(
                "Done",
                f"Exported {row_count} row(s) to:\n{output_obj}",
            )

    def _on_extraction_error(
        self,
        *,
        logs: list[tuple[str, str | None]],
        error_text: str,
        details: str,
    ) -> None:
        for message, tag in logs:
            self._log(message, tag=tag)

        self._log(f"✖ Error: {error_text}\n{details}", tag="error")
        self._is_extracting = False
        self.extract_btn.configure(state="normal")
        self.status_text_var.set("Extraction failed.")
        messagebox.showerror(
            "Extraction failed",
            f"{error_text}\n\nThe Log contains the technical details.",
        )


def main() -> None:
    app = CVEExtractorApp()
    app.mainloop()


if __name__ == "__main__":
    main()
