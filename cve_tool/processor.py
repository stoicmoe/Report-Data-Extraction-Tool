import re
from pathlib import Path

from openpyxl.styles import Font, PatternFill
import pandas as pd

from cve_tool.excel_parser import excel_to_rows, extract_cves_from_excel, verify_excel_cves
from cve_tool.models import CVERow, ParsedReport
from cve_tool.pdf_parser import _is_insignificant_text, parse_report, unique_cves, verify_pdf_cves


EXCEL_EXTENSIONS = {".xlsx", ".xls", ".xlsm"}
PDF_EXTENSIONS = {".pdf"}
REPORTS_KEY = "__reports__"


def _normalize_lookup(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", (value or "").lower())


def _excel_files_in_folder(folder: Path, *, recursive: bool = False) -> list[Path]:
    paths = folder.rglob("*") if recursive else folder.iterdir()
    return sorted(path for path in paths if path.is_file() and path.suffix.lower() in EXCEL_EXTENSIONS)


def find_referenced_excels(pdf_path: Path, *, section_text: str = "", search_root: Path | None = None) -> list[Path]:
    root = Path(search_root) if search_root is not None else pdf_path.parent
    section_key = _normalize_lookup(section_text)
    if not section_key:
        return []
    return [
        path for path in _excel_files_in_folder(root, recursive=True)
        if path.name.casefold() in section_text.casefold()
        or (len(_normalize_lookup(path.stem)) >= 5 and _normalize_lookup(path.stem) in section_key)
    ]


def _rows_from_cves(report: ParsedReport, cves: list[str]) -> list[CVERow]:
    if not cves:
        return [CVERow(report_id=report.report_id, vendor=report.vendor, cve_id="")]
    return [CVERow(report_id=report.report_id, vendor=report.vendor, cve_id=cve) for cve in cves]


def _describe_sequence_difference(expected: list[str], actual: list[str]) -> str:
    for index, (expected_cve, actual_cve) in enumerate(zip(expected, actual), start=1):
        if expected_cve != actual_cve:
            return f"row {index}: expected {expected_cve}, found {actual_cve}"
    return f"expected {len(expected)} CVE(s), found {len(actual)}" if len(expected) != len(actual) else "unknown sequence difference"


def _report_metadata(report: ParsedReport) -> dict[str, object]:
    return {
        "issuance_date": report.issuance_date,
        "severity": report.severity,
        "vendor": report.vendor,
        "title": report.title,
        "description": report.description,
        "affected_products": report.affected_products,
        "affected_versions": report.affected_versions,
        "iocs": report.iocs,
        "references": report.references,
    }


def _local_cve_info(report: ParsedReport, cves: list[str]) -> dict[str, dict]:
    # Reports commonly list products and CVEs independently. Keep CVE fields empty
    # until the document provides an explicit per-CVE association.
    result: dict[str, dict] = {
        cve: {"affected_products": [], "affected_versions": []}
        for cve in cves
    }
    result[REPORTS_KEY] = {report.report_id: _report_metadata(report)}
    return result


def _merge_cve_info(target: dict[str, dict], source: dict[str, dict]) -> None:
    target.update({key: value for key, value in source.items() if key != REPORTS_KEY})
    target.setdefault(REPORTS_KEY, {}).update(source.get(REPORTS_KEY, {}))


def _report_cves(report: ParsedReport, pdf_path: Path, search_root: Path) -> tuple[list[str], list[Path]]:
    excel_paths = find_referenced_excels(pdf_path, section_text=report.exploited_text, search_root=search_root)
    if not excel_paths:
        return report.exploited_cves, []
    cves: list[str] = []
    for excel_path in excel_paths:
        cves.extend(extract_cves_from_excel(excel_path))
    return unique_cves(cves), excel_paths


def process_pdf_file(pdf_path: Path) -> tuple[list[CVERow], dict[str, dict]]:
    report = parse_report(Path(pdf_path))
    cves, _ = _report_cves(report, Path(pdf_path), Path(pdf_path).parent)
    return _rows_from_cves(report, cves), _local_cve_info(report, cves)


def process_excel_file(excel_path: Path) -> list[CVERow]:
    return excel_to_rows(excel_path)


def process_folder(folder_path: Path) -> tuple[list[CVERow], list[str], bool, dict[str, dict]]:
    folder_path = Path(folder_path)
    rows: list[CVERow] = []
    messages: list[str] = []
    valid = True
    cve_info_map: dict[str, dict] = {REPORTS_KEY: {}}
    pdf_files = sorted(path for path in folder_path.rglob("*") if path.is_file() and path.suffix.lower() in PDF_EXTENSIONS)
    if not pdf_files:
        return rows, [f"No PDF reports found in {folder_path}"], valid, cve_info_map

    for pdf_path in pdf_files:
        report = parse_report(pdf_path)
        try:
            cves, excel_paths = _report_cves(report, pdf_path, folder_path)
        except Exception as exc:
            cves, excel_paths, valid = [], [], False
            messages.append(f"{pdf_path.name}: could not read referenced Excel file ({exc})")

        report_rows = _rows_from_cves(report, cves)
        rows.extend(report_rows)
        _merge_cve_info(cve_info_map, _local_cve_info(report, cves))

        if excel_paths:
            excel_valid = True
            for excel_path in excel_paths:
                extracted = extract_cves_from_excel(excel_path)
                checked, checked_cves = verify_excel_cves(excel_path, extracted)
                excel_valid = excel_valid and checked
                if not checked:
                    messages.append(f"{pdf_path.name}: Excel validation FAILED for {excel_path.name}; {_describe_sequence_difference(extracted, checked_cves)}")
            valid = valid and excel_valid
            messages.append(f"{pdf_path.name}: {len(cves)} CVE(s) from referenced Excel file(s) ({', '.join(path.name for path in excel_paths)})")
        elif cves:
            pdf_valid, checked_cves = verify_pdf_cves(pdf_path, cves)
            valid = valid and pdf_valid
            messages.append(f"{pdf_path.name}: {len(cves)} CVE(s) from Vulnerabilities Exploited")
            if not pdf_valid:
                messages.append(f"{pdf_path.name}: PDF validation FAILED; {_describe_sequence_difference(cves, checked_cves)}")
        elif _is_insignificant_text(report.exploited_text):
            messages.append(f"{pdf_path.name}: no exploited vulnerabilities reported")
        else:
            valid = False
            messages.append(f"{pdf_path.name}: no CVE IDs in Vulnerabilities Exploited and no referenced Excel found")

    return rows, messages, valid, cve_info_map


def _row_export_data(row: CVERow, cve_info_map: dict[str, dict] | None) -> dict[str, str]:
    cve_info_map = cve_info_map or {}
    cve_info = cve_info_map.get(row.cve_id, {})
    report_info = cve_info_map.get(REPORTS_KEY, {}).get(row.report_id, {})
    products = cve_info.get("affected_products") or report_info.get("affected_products", [])
    versions = cve_info.get("affected_versions") or report_info.get("affected_versions", [])
    return {
        "Report_ID": row.report_id,
        "Vendor": row.vendor,
        "CVE_ID": row.cve_id,
        "Affected Products": "; ".join(products),
        "Affected Versions": "; ".join(versions),
        "Severity": str(report_info.get("severity", "")),
    }


def verify_export_rows(rows: list[CVERow], output_path: Path, cve_info_map: dict[str, dict] | None = None) -> tuple[bool, str]:
    result = pd.read_excel(output_path, dtype=str, keep_default_na=False) if Path(output_path).suffix.lower() in {".xlsx", ".xls", ".xlsm"} else pd.read_csv(output_path, dtype=str, keep_default_na=False)
    expected = pd.DataFrame([_row_export_data(row, cve_info_map) for row in rows])
    if list(result.columns) != list(expected.columns):
        return False, f"result columns are {list(result.columns)}, expected {list(expected.columns)}"
    return (True, f"final result-sheet validation passed for {len(rows)} row(s)") if result.equals(expected) else (False, "result-sheet values do not match exported rows")


def export_rows(rows: list[CVERow], output_path: Path, cve_info_map: dict[str, dict] | None = None) -> None:
    output_path = Path(output_path)
    results = pd.DataFrame([_row_export_data(row, cve_info_map) for row in rows])
    if output_path.suffix.lower() not in {".xlsx", ".xls", ".xlsm"}:
        results.to_csv(output_path, index=False, encoding="utf-8-sig")
        return
    report_rows = []
    for report_id, info in (cve_info_map or {}).get(REPORTS_KEY, {}).items():
        report_rows.append({"Report_ID": report_id, "Issuance Date": info.get("issuance_date", ""), "Severity": info.get("severity", ""), "Vendor": info.get("vendor", ""), "Title": info.get("title", ""), "Description": info.get("description", ""), "IOCs": info.get("iocs", ""), "References": "; ".join(info.get("references", []))})
    with pd.ExcelWriter(output_path, engine="openpyxl") as writer:
        results.to_excel(writer, sheet_name="CVE Results", index=False)
        pd.DataFrame(report_rows).to_excel(writer, sheet_name="Report Information", index=False)
        for worksheet in writer.sheets.values():
            for cell in worksheet[1]:
                cell.fill = PatternFill(fill_type="solid", fgColor="DDEBF7")
                cell.font = Font(bold=True, color="2F75B5")
            for column in worksheet.iter_cols():
                for cell in column:
                    cell.number_format = "@"
