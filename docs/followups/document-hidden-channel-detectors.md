# Follow-on spec ticket: document hidden-channel detectors (OD-MID-5 option C)

- **Status:** open, ticketed 2026-10-04.
- **Origin:** `docs/markitdown-spec.md` §13, OD-MID-5 (the operator chose A now, with C as a follow-on), and CISO MID-C8.
- **Must exist before:** the Gate 3 CISO re-review of the MarkItDown integration.

## Problem
Documents reach the scanner with `html=None`, so the HTML hidden-channel signal (`hidden_channel_instruction`) never fires. Hidden content therefore arrives as ordinary prose and can only be annotated, not blocked, under the D2 invariant. Examples:
- PDF: invisible, white, tiny, off-page and hidden-layer text.
- DOCX: `w:vanish` runs.
- PPTX: hidden slides, speaker notes and off-slide shapes.
- XLSX: very-hidden sheets.

## Scope of the follow-on spec
- Structural extraction inside the sandboxed worker that tags each text span with its visibility channel.
- A detector contract that feeds those channels into `hidden_channel_instruction`.
- A separate CISO pass.
