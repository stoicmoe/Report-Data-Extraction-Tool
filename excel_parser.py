# ============================================================
# 1. Libraries and imports
# ============================================================
# These libraries provide regular expressions, file path handling,
# Excel reading, and the shared CVE model/helper functions.

import re
from pathlib import Path

import pandas as pd
from openpyxl import load_workbook

from cve_tool.models import CVERow
from cve_tool.pdf_parser import (
    extract_report_id,
    normalize_cve,
    unique_cves,
)


# ============================================================
# 2. CVE identifier pattern
# ============================================================
# CVE values may appear alone, in a list, or inside descriptive cell text.
# This pattern captures every complete CVE identifier without accepting a
# partial identifier embedded inside a larger value.

CVE_CELL_PATTERN = re.compile(
    r"(?<![A-Z0-9_-])(CVE-\d{4}-\d+)(?![A-Z0-9_-])",
    re.IGNORECASE,
)


# ============================================================
# 3. Extract CVE identifiers from an Excel workbook
# ============================================================
# This function reads every worksheet and scans its cells for CVE values.
# It returns normalized, unique CVE identifiers found in the workbook.

def extract_cves_from_excel(excel_path: Path) -> list[str]:
    excel_path = Path(excel_path)
    cves: list[str] = []

    # The report-provided workbook does not have a stable CVE column. Read all
    # sheets without treating any row as column names, then scan every cell.
    sheets = pd.read_excel(excel_path, sheet_name=None, header=None)
    for sheet in sheets.values():
        for row in sheet.itertuples(index=False, name=None):
            for value in row:
                if pd.isna(value):
                    continue

                text = str(value)
                cves.extend(
                    normalize_cve(match.group(1))
                    for match in CVE_CELL_PATTERN.finditer(text)
                )

    return unique_cves(cves)


def _extract_cves_with_openpyxl(excel_path: Path) -> list[str]:
    cves: list[str] = []
    workbook = load_workbook(excel_path, read_only=True, data_only=True)
    try:
        for worksheet in workbook.worksheets:
            rows = worksheet.iter_rows(values_only=True)
            next(rows, None)  # Row one is the report-provided header.
            for row in rows:
                for value in row:
                    if value is None:
                        continue
                    cves.extend(
                        normalize_cve(match.group(1))
                        for match in CVE_CELL_PATTERN.finditer(str(value))
                    )
    finally:
        workbook.close()

    return unique_cves(cves)


def verify_excel_cves(excel_path: Path, expected_cves: list[str]) -> tuple[bool, list[str]]:
    """Independently re-read a workbook and return its CVEs in source order."""
    excel_path = Path(excel_path)
    if excel_path.suffix.lower() in {".xlsx", ".xlsm"}:
        checked_cves = _extract_cves_with_openpyxl(excel_path)
    else:
        # openpyxl cannot read legacy .xls files; still perform a second full pass.
        checked_cves = extract_cves_from_excel(excel_path)

    return checked_cves == expected_cves, checked_cves


# ============================================================
# 4. Convert Excel CVEs into application rows
# ============================================================
# This function prepares the metadata for the report and converts each
# extracted CVE into a CVERow object. If no CVEs are found, it returns one
# empty row so the report can still represent the processed workbook.

def excel_to_rows(
    excel_path: Path,
    *,
    report_id: str | None = None,
    vendor: str | None = None,
) -> list[CVERow]:
    excel_path = Path(excel_path)
    resolved_report_id = extract_report_id("", report_id or excel_path.stem)
    resolved_vendor = vendor or excel_path.stem
    cves = extract_cves_from_excel(excel_path)

    if not cves:
        return [
            CVERow(
                report_id=resolved_report_id,
                vendor=resolved_vendor,
                cve_id="",
            )
        ]

    return [
        CVERow(
            report_id=resolved_report_id,
            vendor=resolved_vendor,
            cve_id=cve,
        )
        for cve in cves
    ]
