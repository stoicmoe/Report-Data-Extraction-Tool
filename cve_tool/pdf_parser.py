# ============================================================
# SECTION 1: IMPORTS AND DEPENDENCIES
# ============================================================
import re
from pathlib import Path

import pdfplumber
from cve_tool.models import CVERow, ParsedReport


# ============================================================
# SECTION 2: REGULAR EXPRESSION PATTERNS
# ============================================================
CVE_PATTERN = re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)

# A report ID is an identifier, not a date. The lookarounds avoid matching the
# trailing portion of a numeric date such as 12/8/2026 as 8/2026.
REPORT_ID_NUMBER_YEAR = re.compile(r"(?<![\d/])(\d+/\d{4})(?![\d/])")

SECTION_REPORT_TITLE = re.compile(
    r"Report\s*Title\s*:?",
    re.IGNORECASE,
)

SECTION_EXPLOITED = re.compile(
    r"Vulnerabilit(?:y|ies)\s*Exploited\s*:?",
    re.IGNORECASE,
)

SECTION_PATCHED = re.compile(
    r"Vulnerabilit(?:y|ies)\s*Patched\s*:?",
    re.IGNORECASE,
)

SECTION_AFFECTED = re.compile(
    r"(?:(?:Sample\s+of\s+(?:the\s+)?)?Affected\s+(?:Products?|Versions?|Systems?|Platforms?|Software)|(?:Products?|Versions?|Systems?|Platforms?|Software)\s+Affected)\s*:?",
    re.IGNORECASE,
)

NEXT_SECTION = re.compile(
    r"(?:\n|^|\s{2,})(?:Report\s+\w+|Severity|Description|Vulnerabilit(?:y|ies)\s+\w+|Affected\s+\w+|"
    r"Indicators\s+of\s+Compromise|IOCs|Mitigations|Summary|Conclusion|"
    r"Appendix|References|Scope|Methodology)\s*:?",
    re.IGNORECASE,
)

SECTION_HEADER_LINE = re.compile(
    r"^(?:Report\s+\w+|Severity|Description|Vulnerabilit(?:y|ies)\s+\w+|Affected\s+\w+|"
    r"Indicators\s+of\s+Compromise|IOCs|Mitigations|Summary|Conclusion|"
    r"Appendix|References|Scope|Methodology)\b",
    re.IGNORECASE,
)

YEAR = r"\d{4}"

MONTH_NAME = (
    r"(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|"
    r"jul(?:y)?|aug(?:ust)?|sep(?:tember)?|oct(?:ober)?|nov(?:ember)?|"
    r"dec(?:ember)?)"
)

DAY_NAME = (
    r"(?:monday|tuesday|wednesday|thursday|friday|saturday|sunday)"
)

VENDOR_SUFFIX_PATTERN = re.compile(
    rf"\s+(?:"
    rf"patch\s+{DAY_NAME}"
    rf"|{MONTH_NAME}\s+{YEAR}\s+patch\s+{DAY_NAME}"
    rf"|{MONTH_NAME}\s+{YEAR}"
    rf"|{YEAR}\s+patch\s+{DAY_NAME}"
    rf")\s*$",
    re.IGNORECASE,
)

# ============================================================
# SECTION 3: INSIGNIFICANT TEXT VALUES
# ============================================================
INSIGNIFICANT_TEXT = {
    "",
    "-",
    "--",
    "—",
    "n/a",
    "na",
    "none",
    "nil",
    "not applicable",
    "no known exploited vulnerabilities",
    "no exploited vulnerabilities",
}


# ============================================================
# SECTION 4: CVE NORMALIZATION
# ============================================================
def normalize_cve(cve: str) -> str:
    return cve.upper()

def unique_cves(cves: list[str]) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []

    for cve in cves:
        normalized = normalize_cve(cve)

        if normalized not in seen:
            seen.add(normalized)
            ordered.append(normalized)

    return ordered


# ============================================================
# SECTION 5: CVE EXTRACTION FROM TEXT
# ============================================================
def extract_cves_from_text(text: str) -> list[str]:
    return unique_cves(CVE_PATTERN.findall(text or ""))

# ============================================================
# SECTION 6: REPORT ID EXTRACTION
# ============================================================
def _normalize_report_id(value: str) -> str:
    text = (value or "").strip()

    if not text:
        return ""

    number_year = REPORT_ID_NUMBER_YEAR.search(text)

    if number_year:
        return number_year.group(1)

    return ""


def extract_report_id(text: str, fallback: str) -> str:
    # PDF table extraction can reorder header cells, so scan the whole document
    # rather than trusting the text captured directly after the header label.
    return _normalize_report_id(text) or _normalize_report_id(fallback)


# ============================================================
# SECTION 7: VENDOR EXTRACTION
# ============================================================
def extract_vendor(text: str, fallback: str) -> str:
    match = SECTION_REPORT_TITLE.search(text or "")

    if not match:
        return fallback

    start = match.end()
    remainder = text[start:]

    next_match = NEXT_SECTION.search(remainder)

    if next_match:
        remainder = remainder[: next_match.start()]

    title_lines: list[str] = []

    for line in remainder.splitlines():
        stripped = line.strip()

        if not stripped:
            continue

        if SECTION_HEADER_LINE.match(stripped):
            break

        title_lines.append(stripped)
        break

    if not title_lines:
        return fallback

    title = title_lines[0].strip(" ,;:-")

    if not title:
        return fallback

    vendor = VENDOR_SUFFIX_PATTERN.sub("", title).strip(" ,;:-")

    return vendor or title


# ============================================================
# SECTION 8: GENERIC SECTION TEXT EXTRACTION
# ============================================================
def extract_section_text(
    full_text: str,
    section_pattern: re.Pattern[str],
) -> str:
    if not full_text:
        return ""

    match = section_pattern.search(full_text)

    if not match:
        return ""

    start = match.end()
    remainder = full_text[start:]

    next_match = NEXT_SECTION.search(remainder)

    if next_match:
        remainder = remainder[: next_match.start()]

    return remainder.strip()


AFFECTED_INDICATOR_PATTERN = re.compile(
    r"(?:affected\s+(?:products?|versions?|systems?|platforms?|software)|(?:products?|versions?|systems?|platforms?|software)\s+affected)",
    re.IGNORECASE,
)


def has_affected_version_indicator(text: str) -> bool:
    """
    Check if the text contains the word 'affected' in any casing.
    """
    if not text:
        return False
    return bool(re.search(r"\baffected\b", text, re.IGNORECASE))


def extract_affected_section_text(full_text: str) -> str:
    """
    Locally extract the text within the Affected Products/Versions section if present.
    """
    if not full_text:
        return ""
    return extract_section_text(full_text, SECTION_AFFECTED)


def extract_local_affected_products(text: str) -> list[str]:
    """
    Extract bulleted or listed products from the affected products section.
    """
    sec = extract_affected_section_text(text)
    if not sec:
        return []
    products = []
    for line in sec.splitlines():
        line = line.strip(" •\t\r\n-*.,;")
        if line and not line.lower().startswith("vulnerabilit"):
            products.append(line)
    return products


# ============================================================
# SECTION 9: TEXT SIGNIFICANCE CHECKING
# ============================================================
def _is_insignificant_text(text: str) -> bool:
    normalized = re.sub(
        r"\s+",
        " ",
        (text or "").strip().lower(),
    )

    normalized = normalized.strip(".,;:-")

    return normalized in INSIGNIFICANT_TEXT


def _non_cve_remainder(text: str) -> str:
    remainder = CVE_PATTERN.sub(" ", text or "")

    remainder = re.sub(
        r"[\s,;|/\\]+",
        " ",
        remainder,
    )

    return remainder.strip(" .,;:-_")


def text_has_non_cve_content(text: str) -> bool:
    if not text or _is_insignificant_text(text):
        return False

    remainder = _non_cve_remainder(text)

    return bool(remainder) and not _is_insignificant_text(remainder)


# ============================================================
# SECTION 10: PDF TEXT EXTRACTION
# ============================================================
def extract_pdf_text(pdf_path: Path) -> str:
    parts: list[str] = []

    with pdfplumber.open(pdf_path) as pdf:
        for page in pdf.pages:
            page_text = page.extract_text() or ""

            if page_text:
                parts.append(page_text)

    return "\n".join(parts)


SECTION_HEADERS = {
    "report_id": re.compile(r"^report\s*id\s*(?:&|and)\s*issuance\s*date\s*:?$", re.IGNORECASE),
    "severity": re.compile(r"^severity\s*:?$", re.IGNORECASE),
    "title": re.compile(r"^report\s*title\s*:?$", re.IGNORECASE),
    "description": re.compile(r"^description\s*:?$", re.IGNORECASE),
    "affected_products": re.compile(r"^(?:sample\s+of\s+(?:the\s+)?)?affected\s+products?\s*:?$|^products?\s+affected\s*:?$", re.IGNORECASE),
    "affected_versions": re.compile(r"^(?:affected\s+versions?|product\s+versions?|versions?)\s*:?$", re.IGNORECASE),
    "exploited": re.compile(r"^vulnerabilit(?:y|ies)\s+exploited\s*:?$", re.IGNORECASE),
    "iocs": re.compile(r"^(?:indicators?\s+of\s+compromise\s*\(?iocs?\)?|iocs?)\s*:?$", re.IGNORECASE),
    "references": re.compile(r"^references\s*:?$", re.IGNORECASE),
}


def _normalise_space(value: str) -> str:
    return re.sub(r"\s+", " ", value or "").strip()


def _section_name(value: str) -> str | None:
    candidate = _normalise_space(value)
    for name, pattern in SECTION_HEADERS.items():
        if pattern.match(candidate):
            return name
    return None


def _clean_list_entry(value: str) -> str:
    return _normalise_space(value).lstrip("•*- ").rstrip(".,;: ")


def _table_lines(page, page_text: str) -> list[str]:
    lines: list[str] = []
    try:
        tables = page.extract_tables() or []
    except Exception:
        tables = []

    for table in tables:
        for row in table or []:
            # Keep line breaks inside a cell so multi-line lists stay separate entries.
            cells = [_cell_text(cell) for cell in row or [] if _cell_text(cell)]
            if not cells:
                continue
            if len(cells) == 1:
                lines.extend(cells[0].splitlines())
            else:
                label, *values = cells
                lines.append(_normalise_space(label))
                for value in values:
                    lines.extend(part for part in value.splitlines() if part.strip())

    if lines:
        return lines
    return page_text.splitlines()


def _metadata_value(lines: list[str], label: str) -> str:
    for index, line in enumerate(lines):
        match = re.match(rf"^{label}\s*:\s*(.*)$", _normalise_space(line), re.IGNORECASE)
        if match and match.group(1):
            return match.group(1).strip()
        if match and index + 1 < len(lines):
            return _normalise_space(lines[index + 1])
    return ""


def _extract_issuance_date(value: str) -> str:
    report_id_match = REPORT_ID_NUMBER_YEAR.search(value or "")
    remainder = (value or "").replace(report_id_match.group(1), "") if report_id_match else value or ""
    date_match = re.search(r"\b(?:\d{1,2}[/-]){2}\d{4}\b|\b\d{4}[/-]\d{1,2}[/-]\d{1,2}\b", remainder)
    return date_match.group(0) if date_match else ""


def parse_report(pdf_path: Path) -> ParsedReport:
    """Parse one PDF in a single table-first, local-only pass."""
    pdf_path = Path(pdf_path)
    lines: list[str] = []
    full_text_parts: list[str] = []

    with pdfplumber.open(pdf_path) as pdf:
        for page in pdf.pages:
            page_text = page.extract_text() or ""
            full_text_parts.append(page_text)
            lines.extend(_normalise_space(line) for line in _table_lines(page, page_text) if _normalise_space(line))

    full_text = "\n".join(full_text_parts)
    sections: dict[str, list[str]] = {name: [] for name in SECTION_HEADERS}
    active_section: str | None = None

    for line in lines:
        inline_match = re.match(
            r"^(Report\s*ID\s*(?:&|and)\s*Issuance\s*Date|Severity|Report\s*Title|Description|"
            r"(?:Sample\s+of\s+(?:the\s+)?)?Affected\s+Products?|Products?\s+Affected|"
            r"Affected\s+Versions?|Product\s+Versions?|Versions?|Vulnerabilit(?:y|ies)\s+Exploited|"
            r"(?:Indicators?\s+of\s+Compromise\s*\(?IOCs?\)?|IOCs?)|References)\s*:\s*(.+)$",
            line,
            re.IGNORECASE,
        )
        if inline_match:
            active_section = _section_name(inline_match.group(1))
            if active_section:
                sections[active_section].append(inline_match.group(2))
            continue

        header = _section_name(line)
        if header:
            active_section = header
            continue

        if active_section:
            sections[active_section].append(line)

    report_id_value = " ".join(sections["report_id"]) or _metadata_value(lines, r"report\s*id(?:\s*&\s*issuance\s*date)?")
    report_id = extract_report_id(report_id_value or full_text, pdf_path.stem)
    title = " ".join(sections["title"]) or _metadata_value(lines, r"report\s*title")
    vendor = extract_vendor(f"Report Title: {title}", pdf_path.stem) if title else extract_vendor(full_text, pdf_path.stem)
    products = [_clean_list_entry(value) for value in sections["affected_products"]]
    versions = [_clean_list_entry(value) for value in sections["affected_versions"]]
    references = [_clean_list_entry(value) for value in sections["references"]]

    return ParsedReport(
        report_id=report_id,
        issuance_date=_extract_issuance_date(report_id_value),
        severity=" ".join(sections["severity"]) or _metadata_value(lines, r"severity"),
        vendor=vendor or pdf_path.stem,
        title=title,
        description="\n".join(sections["description"]).strip(),
        affected_products=[value for value in products if value],
        exploited_cves=unique_cves(extract_cves_from_text("\n".join(sections["exploited"]))),
        exploited_text="\n".join(sections["exploited"]).strip(),
        iocs="\n".join(sections["iocs"]).strip(),
        references=[value for value in references if value],
        affected_versions=[value for value in versions if value],
    )


# ============================================================
# SECTION 11: PDF TABLE CELL HANDLING
# ============================================================
def _cell_text(cell) -> str:
    if cell is None:
        return ""

    return str(cell).strip()


# ============================================================
# SECTION 12: MAIN PDF SECTION DATA EXTRACTION
# ============================================================
def extract_section_data_from_pdf(
    pdf_path: Path,
    *,
    section: str = "exploited",
) -> tuple[str, str, str, str, list[str]]:
    """
    Extract (report_id, vendor, section_text, full_text, cves) from a PDF report.

    Extracts CVEs specifically from the requested section (table cells and body
    text), seamlessly ignoring page breaks when tables or sections extend across
    one or more pages, while preventing overview/sample CVEs in other sections
    from leaking into the result.
    """

    pdf_path = Path(pdf_path)

    section_pattern = (
        SECTION_EXPLOITED
        if section == "exploited"
        else SECTION_PATCHED
    )

    pages_text: list[str] = []
    section_parts: list[str] = []
    cves: list[str] = []

    in_section = False

    with pdfplumber.open(pdf_path) as pdf:
        for page in pdf.pages:

            # Extract normal page text
            p_text = page.extract_text() or ""

            if p_text:
                pages_text.append(p_text)

            # Extract tables from the page
            try:
                tables = page.extract_tables() or []
            except Exception:
                tables = []

            for table in tables:
                for row in table or []:
                    row_cells = [_cell_text(c) for c in (row or []) if c is not None and _cell_text(c)]
                    if row_cells:
                        row_line = " : ".join(row_cells)
                        if row_line not in p_text:
                            pages_text.append(row_line)

            # Process every table
            for table in tables:

                if not table:
                    continue

                # Process every row
                for row in table:

                    if not row:
                        continue

                    # Clean and collect non-empty cells
                    cells = [
                        _cell_text(c)
                        for c in row
                        if c is not None and _cell_text(c)
                    ]

                    if not cells:
                        continue

                    # Combine the row cells into one string
                    row_text = " ".join(cells)

                    # Check if this row starts the requested section
                    if section_pattern.search(row_text):
                        in_section = True

                        for cell in cells:
                            if not section_pattern.search(cell):
                                section_parts.append(cell)
                                cves.extend(
                                    extract_cves_from_text(cell)
                                )

                        continue

                    # Process rows while inside the requested section
                    if in_section:

                        is_next = False

                        for cell in cells:
                            cell_clean = re.sub(
                                r"\s+",
                                " ",
                                cell,
                            ).strip()

                            if SECTION_HEADER_LINE.match(cell_clean):
                                is_next = True
                                break

                        # Stop collecting when another section starts
                        if is_next:
                            in_section = False
                            continue

                        # Collect section content and CVEs
                        for cell in cells:
                            section_parts.append(cell)
                            cves.extend(
                                extract_cves_from_text(cell)
                            )

    # Combine all page text
    full_text = "\n".join(pages_text)

    # Extract report ID and vendor
    report_id = extract_report_id(
        full_text,
        pdf_path.stem,
    )

    vendor = extract_vendor(
        full_text,
        pdf_path.stem,
    )

    # ========================================================
    # FALLBACK: EXTRACT SECTION FROM NORMAL PDF TEXT
    # ========================================================
    if not section_parts:

        match = section_pattern.search(full_text)

        if match:
            remainder = full_text[match.end():]

            sec_lines: list[str] = []

            for line in remainder.splitlines():

                stripped = line.strip()

                if not stripped:
                    continue

                if SECTION_HEADER_LINE.match(stripped):
                    break

                sec_lines.append(stripped)

            sec_text = "\n".join(sec_lines).strip()

            if sec_text:
                section_parts.append(sec_text)
                cves.extend(
                    extract_cves_from_text(sec_text)
                )

    # Combine all extracted section text
    combined_section_text = " \n ".join(
        section_parts
    ).strip()

    # Return all extracted information
    return (
        report_id,
        vendor,
        combined_section_text,
        full_text,
        unique_cves(cves),
    )


# ============================================================
# SECTION 13: SIMPLIFIED CVE EXTRACTION FROM PDF
# ============================================================
def extract_cves_from_pdf(
    pdf_path: Path,
    *,
    section: str = "exploited",
    full_text: str | None = None,
) -> tuple[str, str, list[str]]:

    report_id, vendor, _, _, cves = extract_section_data_from_pdf(
        pdf_path,
        section=section,
    )

    return report_id, vendor, cves


# ============================================================
# SECTION 14: PDF CVE VERIFICATION
# ============================================================
def verify_pdf_cves(
    pdf_path: Path,
    expected_cves: list[str],
    *,
    section: str = "exploited",
) -> tuple[bool, list[str]]:
    """
    Re-read a PDF and compare the filtered CVE sequence with the first pass.
    """

    _, _, checked_cves = extract_cves_from_pdf(
        pdf_path,
        section=section,
    )

    return checked_cves == expected_cves, checked_cves


# ============================================================
# SECTION 15: CONVERT PDF DATA INTO CVEROW OBJECTS
# ============================================================
def pdf_to_rows(
    pdf_path: Path,
    *,
    section: str = "exploited",
) -> list[CVERow]:

    report_id, vendor, cves = extract_cves_from_pdf(
        pdf_path,
        section=section,
    )

    # If no CVEs were found, return one row with an empty CVE ID
    if not cves:
        return [
            CVERow(
                report_id=report_id,
                vendor=vendor,
                cve_id="",
            )
        ]

    # Create one CVERow object for every CVE
    return [
        CVERow(
            report_id=report_id,
            vendor=vendor,
            cve_id=cve,
        )
        for cve in cves
    ]