<div align="center">

# CVE Report Extractor

**A desktop tool that reads security advisory PDFs, pulls out the exploited CVEs and report details, double-checks them, and exports everything to a clean Excel sheet.**

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
![Tkinter](https://img.shields.io/badge/GUI-Tkinter-2563EB)
![pdfplumber](https://img.shields.io/badge/PDF-pdfplumber-F87171)
![pandas](https://img.shields.io/badge/pandas-150458?logo=pandas&logoColor=white)
![openpyxl](https://img.shields.io/badge/Excel-openpyxl-217346)

<img src="docs/app.png" alt="CVE Report Extractor after processing a folder of reports" width="760" />

</div>

---

## Overview

Security teams receive advisories as PDFs, each with a report ID, severity, affected products and a list of vulnerabilities being exploited. Copying those CVE IDs into a tracker by hand is slow and easy to get wrong.

CVE Report Extractor does it in one click. Point it at a single PDF, a single Excel sheet or a whole folder of reports, and it produces an Excel workbook with one row per exploited CVE plus a sheet of report details. Every result is verified with a second, independent read before you see it.

## Features

- **Three input modes:** one PDF report, one Excel sheet, or a folder scanned recursively
- **Table-aware PDF parsing:** reads report fields from table cells and body text, even when a section continues onto the next page
- **Pulls out every report field:** report ID, issuance date, severity, vendor, title, description, affected products and versions, exploited CVEs, IOCs and references
- **Follows referenced workbooks:** when a report says "see `file.xlsx`" instead of listing CVEs, the tool finds that workbook in the folder and reads the CVEs from it
- **Ignores sample CVEs:** only CVEs from the *Vulnerabilities Exploited* section are kept, not ones mentioned elsewhere in the report
- **Handles "none" correctly:** reports that list no exploited vulnerabilities are recorded, not flagged as errors
- **Built-in verification:**
  - each PDF or workbook is read a second time and the CVE order is compared
  - the exported file is read back and checked against what was extracted
- **Excel or CSV export:** a *CVE Results* sheet and a *Report Information* sheet, with styled headers and text-formatted cells
- **Modern dark UI** with a live, colour-coded log. Processing runs in the background so the window never freezes, and it renders sharply on high-DPI screens

## How it works

| Sample input (PDF advisory) | Output (CVE Results sheet) |
| :---: | :---: |
| <img src="docs/sample-report.png" alt="Sample advisory PDF" /> | <img src="docs/output.png" alt="Exported CVE results" /> |

The screenshots come from running the tool on the fictional reports in [`samples/`](samples):

| File | What it shows |
| --- | --- |
| `advisory_14-2026_northwind.pdf` | CVEs listed directly in the report |
| `advisory_15-2026_contoso.pdf` + `contoso_exploited_cves.xlsx` | CVEs kept in a separate workbook that the report points to |
| `advisory_16-2026_fabrikam.pdf` | A report with no exploited vulnerabilities |

## Getting started

### Requirements
- Python 3.10 or newer

### Run it
On Windows, double-click **`run.bat`**. It installs the dependencies and starts the app.

Or from a terminal:

```bash
pip install -r requirements.txt
python app.py
```

### Try it on the samples
1. Choose **Folder Batch Scanner**.
2. Browse to the `samples` folder.
3. Pick where to save the export, for example `cve_results.xlsx`.
4. Click **Start Extraction**.

### Expected report layout
The parser looks for these labels, either as table rows or as headings: *Report ID & Issuance Date*, *Severity*, *Report Title*, *Description*, *Affected Products*, *Affected Versions*, *Vulnerabilities Exploited*, *Indicators of Compromise (IOCs)* and *References*. The vendor is taken from the report title.

## Project structure

```
app.py                 Desktop interface (Tkinter)
run.bat                One-click launcher for Windows
requirements.txt
cve_tool/
  pdf_parser.py        Reads report fields and exploited CVEs from PDFs
  excel_parser.py      Reads CVEs from Excel sheets
  processor.py         Runs single files or folders, verifies and exports
  models.py            Data classes for reports and CVE rows
samples/               Fictional reports to try the tool on
docs/                  Images used in this README
```

## Tech stack

| Area | Library |
| --- | --- |
| Interface | Tkinter |
| PDF reading | pdfplumber |
| Excel reading and writing | pandas, openpyxl |
