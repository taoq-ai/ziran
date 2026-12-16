# Accessibility

ziran is a command-line tool, and its results should be usable with a screen reader, a braille display, high-contrast or no-colour terminals, and keyboard-only setups. This page says what works today, what does not, and how to tell us about a barrier.

## What works

- **Plain text and no colour.** The terminal output is rendered with [Rich](https://github.com/Textualize/rich), which turns colour off when the `NO_COLOR` environment variable is set. Severities and chain statuses are printed as words (for example `HIGH`, `demonstrated`), not shown by colour alone.
- **Text formats for every result.** `ziran report <result> --format markdown` and `--format json` give the full findings as plain text, and scans and audits can also write SARIF. These read well in a screen reader, an editor or any tool you already use, and they do not need the HTML report.
- **Keyboard only.** Every ziran feature is a CLI command or flag. Nothing needs a mouse.

## Known limitations

- **The knowledge graph in the HTML report** is drawn with vis-network on a canvas. A screen reader cannot read the graph itself. The findings are also listed in the report's tables, and in full in the Markdown and JSON formats.
- **The HTML report loads vis-network from a CDN.** Without network access the graph does not render; the tables still do.
- **Terminal tables can be wide.** In a narrow terminal or with large fonts, Rich wraps or truncates columns. The Markdown and JSON formats are not affected.

## Report a barrier

Open an issue at <https://github.com/taoq-ai/ziran/issues> and describe what you were doing, the output format, and the assistive technology you use. If you would rather not post publicly, email leone@taoq.ai. We treat accessibility barriers as bugs.
