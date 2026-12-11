# Vendored files

| File | Source | Version | SHA-256 | License |
|---|---|---|---|---|
| `mermaid.min.js` | npm `mermaid`, `dist/mermaid.min.js` | 12.4.1 | `9b5293fd4b93ee841010d1089147c585d2a29a7f9605070d2a0d8d3c32f90820` | MIT (`mermaid.LICENSE`) |

Used only at render time: `render_report.py` loads it into a throwaway page in headless Chromium,
turns the DFD source into static SVG and embeds that SVG. The report itself contains no script, so
it stays self-contained and works offline and in the PDF.

Update: `npm pack mermaid@<version>`, copy `package/dist/mermaid.min.js` and `package/LICENSE`,
update this table.
