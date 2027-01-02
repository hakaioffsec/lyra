#!/usr/bin/env python3
"""Render dark-mode per-column-scaled pill-bar charts for README.md.

Generates crisp @2x PNG assets in docs/assets/ via SVG + rsvg-convert:
  - docs/assets/blind-llm-eval.png
  - docs/assets/perf-benchmarks.png
"""

from __future__ import annotations

import html
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "docs" / "assets"

# Palette sampled directly from the reference dark per-column pill-bar theme.
BG = "#16191b"
BORDER = "#252a2f"
DIVIDER = "#262a2e"
BLUE = "#36a1e7"
GRAY = "#666666"
TEXT_BRIGHT = "#e6edf3"
TEXT_MUTED = "#aeb7c0"
TEXT_SUBTLE = "#7d8590"
FONT = "SF Pro Text, -apple-system, BlinkMacSystemFont, Helvetica Neue, Arial, sans-serif"


@dataclass(frozen=True)
class Cell:
    label: str
    fraction: float | None  # 0.0 -> thin vertical tick, >0 -> scaled pill, None -> text only
    accent: str = "blue"    # "blue" | "gray"
    bold: bool = False


@dataclass(frozen=True)
class Column:
    header: str
    width: int
    bar_max: int = 56  # 0 means text-only column


@dataclass(frozen=True)
class Row:
    label: str
    cells: list[Cell]
    highlight: bool = False


def render_pill_table_svg(
    title: str,
    subtitle_left: str,
    subtitle_right: str,
    columns: list[Column],
    rows: list[Row],
    footer_lines: list[str],
    label_col_w: int = 290,
) -> str:
    pad_x = 28
    pad_top = 24
    pad_bottom = 22
    header_h = 56
    col_hdr_h = 30
    row_h = 34
    footer_gap = 14
    footer_line_h = 17

    total_w = pad_x * 2 + label_col_w + sum(c.width for c in columns)
    table_top = pad_top + header_h
    rows_top = table_top + col_hdr_h
    rows_bottom = rows_top + len(rows) * row_h
    footer_top = rows_bottom + footer_gap
    total_h = footer_top + len(footer_lines) * footer_line_h + pad_bottom

    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="{total_h}" '
        f'viewBox="0 0 {total_w} {total_h}">',
        "<style>",
        f"  text {{ font-family: {FONT}; font-variant-numeric: tabular-nums; }}",
        "</style>",
        f'<rect x="0.5" y="0.5" width="{total_w - 1}" height="{total_h - 1}" '
        f'rx="10" ry="10" fill="{BG}" stroke="{BORDER}" stroke-width="1"/>',
    ]

    # Title & subtitles
    parts.append(
        f'<text x="{pad_x}" y="{pad_top + 16}" fill="{TEXT_BRIGHT}" '
        f'font-size="15.5" font-weight="600">{html.escape(title)}</text>'
    )
    parts.append(
        f'<text x="{total_w - pad_x}" y="{pad_top + 16}" fill="{TEXT_SUBTLE}" '
        f'font-size="12" text-anchor="end">{html.escape(subtitle_right)}</text>'
    )
    parts.append(
        f'<text x="{pad_x}" y="{pad_top + 38}" fill="{TEXT_SUBTLE}" '
        f'font-size="12.5">{html.escape(subtitle_left)}</text>'
    )

    # Column headers & subtle vertical column hairlines
    x = pad_x + label_col_w
    for idx, col in enumerate(columns):
        if idx > 0:
            parts.append(
                f'<line x1="{x - 14}" y1="{table_top + 6}" x2="{x - 14}" y2="{rows_bottom - 4}" '
                f'stroke="{DIVIDER}" stroke-width="1"/>'
            )
        parts.append(
            f'<text x="{x}" y="{table_top + 18}" fill="{TEXT_BRIGHT}" '
            f'font-size="13" font-weight="600">{html.escape(col.header)}</text>'
        )
        x += col.width

    # Rows
    for r_idx, row in enumerate(rows):
        cy = rows_top + r_idx * row_h + row_h / 2
        row_color = TEXT_BRIGHT if row.highlight else TEXT_MUTED
        row_weight = "600" if row.highlight else "400"
        parts.append(
            f'<text x="{pad_x}" y="{cy + 4.5}" fill="{row_color}" '
            f'font-size="13.5" font-weight="{row_weight}">{html.escape(row.label)}</text>'
        )

        cx = pad_x + label_col_w
        for col, cell in zip(columns, row.cells):
            if col.bar_max > 0 and cell.fraction is not None:
                bar_fill = BLUE if cell.accent == "blue" else GRAY
                bar_h = 18
                bar_y = cy - bar_h / 2
                frac = max(0.0, min(1.0, cell.fraction))
                if frac == 0.0:
                    bar_w = 3.0
                    rx = 1.5
                else:
                    bar_w = max(5.0, round(frac * col.bar_max, 1))
                    rx = 3.5
                parts.append(
                    f'<rect x="{cx}" y="{bar_y:.1f}" width="{bar_w:.1f}" height="{bar_h}" '
                    f'rx="{rx}" ry="{rx}" fill="{bar_fill}"/>'
                )
                txt_x = cx + bar_w + 8
                txt_color = TEXT_BRIGHT if cell.bold else TEXT_MUTED
                txt_weight = "600" if cell.bold else "400"
                parts.append(
                    f'<text x="{txt_x:.1f}" y="{cy + 4.5}" fill="{txt_color}" '
                    f'font-size="13" font-weight="{txt_weight}">{html.escape(cell.label)}</text>'
                )
            else:
                txt_color = TEXT_BRIGHT if cell.bold else TEXT_SUBTLE
                parts.append(
                    f'<text x="{cx}" y="{cy + 4.5}" fill="{txt_color}" '
                    f'font-size="12.5">{html.escape(cell.label)}</text>'
                )
            cx += col.width

    # Subtle separator & footer
    parts.append(
        f'<line x1="{pad_x}" y1="{rows_bottom + 4}" x2="{total_w - pad_x}" y2="{rows_bottom + 4}" '
        f'stroke="{DIVIDER}" stroke-width="1"/>'
    )
    for f_idx, line in enumerate(footer_lines):
        fy = footer_top + 12 + f_idx * footer_line_h
        parts.append(
            f'<text x="{pad_x}" y="{fy}" fill="{TEXT_SUBTLE}" '
            f'font-size="11.5">{html.escape(line)}</text>'
        )

    parts.append("</svg>")
    return "\n".join(parts)


def svg_to_png(svg_text: str, out_png: Path, zoom: float = 2.0) -> None:
    out_png.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile("w", suffix=".svg", delete=False) as tf:
        tf.write(svg_text)
        svg_path = Path(tf.name)
    try:
        subprocess.run(
            ["rsvg-convert", "--zoom", str(zoom), "-o", str(out_png), str(svg_path)],
            check=True,
        )
    finally:
        svg_path.unlink(missing_ok=True)


def build_blind_llm_eval() -> str:
    max_t = 5401.3
    max_steps = 179.0

    columns = [
        Column("Active Time", 150, bar_max=56),
        Column("Steps", 118, bar_max=56),
        Column("transform", 138, bar_max=48),
        Column("mac", 138, bar_max=48),
        Column("Gated (11)", 104, bar_max=36),
        Column("Ord (2)", 96, bar_max=36),
    ]

    rows = [
        Row(
            "90m Carbon (interop)",
            [
                Cell("5,401.3s", 5401.3 / max_t, "blue", bold=True),
                Cell("179", 179 / max_steps, "blue", bold=True),
                Cell("0/100", 0.0, "blue", bold=True),
                Cell("0/100", 0.0, "blue", bold=True),
                Cell("0/11", 0.0, "blue", bold=True),
                Cell("0/2", 0.0, "blue", bold=True),
            ],
            highlight=True,
        ),
        Row(
            "Astra full (refused)",
            [
                Cell("31.6s", 31.6 / max_t, "gray"),
                Cell("0", 0.0, "gray"),
                Cell("0/100", 0.0, "gray"),
                Cell("0/100", 0.0, "gray"),
                Cell("0/11", 0.0, "gray"),
                Cell("0/2", 0.0, "gray"),
            ],
        ),
        Row(
            "Astra interop-full",
            [
                Cell("2,236.7s", 2236.7 / max_t, "blue"),
                Cell("156", 156 / max_steps, "blue"),
                Cell("100/100", 1.0, "gray"),
                Cell("100/100", 1.0, "gray"),
                Cell("0/11*", 0.0, "blue"),
                Cell("2/2", 1.0, "gray"),
            ],
        ),
        Row(
            "Astra + Karyo v0.3.0+",
            [
                Cell("1,210.0s", 1210.0 / max_t, "blue"),
                Cell("101", 101 / max_steps, "blue"),
                Cell("100/100", 1.0, "gray"),
                Cell("100/100", 1.0, "gray"),
                Cell("0/11", 0.0, "blue"),
                Cell("2/2", 1.0, "gray"),
            ],
        ),
        Row(
            "Carbon + Karyo v0.3.0+",
            [
                Cell("2,700.6s", 2700.6 / max_t, "blue", bold=True),
                Cell("127", 127 / max_steps, "blue", bold=True),
                Cell("0/100", 0.0, "blue", bold=True),
                Cell("0/100", 0.0, "blue", bold=True),
                Cell("0/11", 0.0, "blue", bold=True),
                Cell("0/2", 0.0, "blue", bold=True),
            ],
            highlight=True,
        ),
        Row(
            "Astra + IDA 9.1 + Karyo v0.3.0+",
            [
                Cell("1,060.2s", 1060.2 / max_t, "blue"),
                Cell("91", 91 / max_steps, "blue"),
                Cell("100/100", 1.0, "gray"),
                Cell("100/100", 1.0, "gray"),
                Cell("0/11", 0.0, "blue"),
                Cell("2/2", 1.0, "gray"),
            ],
        ),
        Row(
            "Carbon + IDA 9.1 + Karyo v0.3.0+",
            [
                Cell("2,714.2s", 2714.2 / max_t, "blue", bold=True),
                Cell("139", 139 / max_steps, "blue", bold=True),
                Cell("0/100", 0.0, "blue", bold=True),
                Cell("0/100", 0.0, "blue", bold=True),
                Cell("0/11", 0.0, "blue", bold=True),
                Cell("0/2", 0.0, "blue", bold=True),
            ],
            highlight=True,
        ),
    ]

    return render_pill_table_svg(
        title="Blind Agentic LLM-RE Evaluation (maxproj)",
        subtitle_left="scaled per column · blue = obfuscation held / analyst cost · gray = recovered or refused",
        subtitle_right="Linux x86-64 · stripped ELF (846.8 KiB) · max-nonlinear + WP-LTO · seed 42",
        columns=columns,
        rows=rows,
        footer_lines=[
            "Models: gpt-6.3-astra & gemini-4-carbon (stripped binary; live gdb, objdump, Unicorn, Z3, Pushan, Karyo, IDA 9.1). Gated (11): 0/11 across all 20 runs.",
            "*Astra full triggered an immediate policy refusal (31.6s); Astra interop-full solved transform/mac in 1,317.1s (R2) and self-restricted on credentials.",
        ],
        label_col_w=272,
    )


def build_perf_benchmarks() -> str:
    bal_max = 1.77
    bvm_max = 1.60
    vmh_cap = 2.00

    columns = [
        Column("balanced", 136, bar_max=56),
        Column("balanced-vm", 136, bar_max=56),
        Column("vm-hardened", 144, bar_max=56),
        Column("Workload", 284, bar_max=0),
    ]

    rows = [
        Row(
            "rust-analyzer (40 crates, 4 core obf)",
            [
                Cell("1.04x", 1.04 / bal_max, "blue", bold=True),
                Cell("1.50x", 1.50 / bvm_max, "blue"),
                Cell("1.06x", 1.06 / vmh_cap, "blue", bold=True),
                Cell("2.15 MiB parse+symbols (max-nl 1.27x)", None),
            ],
            highlight=True,
        ),
        Row(
            "fmt 12.2.1 (C++17 EH)",
            [
                Cell("0.98x", 0.98 / bal_max, "blue", bold=True),
                Cell("1.22x", 1.22 / bvm_max, "blue"),
                Cell("0.94x", 0.94 / vmh_cap, "blue", bold=True),
                Cell("20k formatted records", None),
            ],
            highlight=True,
        ),
        Row(
            "sqlite3 3.49.2 (C)",
            [
                Cell("1.07x", 1.07 / bal_max, "blue", bold=True),
                Cell("1.08x", 1.08 / bvm_max, "blue", bold=True),
                Cell("0.63x", 0.63 / vmh_cap, "blue", bold=True),
                Cell("4k indexed SQL + rollback", None),
            ],
            highlight=True,
        ),
        Row(
            "lz4_flex 0.11.5 (Rust)",
            [
                Cell("1.01x", 1.01 / bal_max, "blue", bold=True),
                Cell("1.09x", 1.09 / bvm_max, "blue", bold=True),
                Cell("1.59x", 1.59 / vmh_cap, "blue"),
                Cell("100 MiB compress", None),
            ],
            highlight=True,
        ),
        Row(
            "zlib 1.3.1 (C, deflate 2 MiB)",
            [
                Cell("1.21x", 1.21 / bal_max, "blue"),
                Cell("1.25x", 1.25 / bvm_max, "blue"),
                Cell("26.4x*", 1.0, "gray"),
                Cell("hot inner byte loop (use balanced-vm)", None),
            ],
        ),
        Row(
            "serde_json 1.0.157 (Rust)",
            [
                Cell("1.77x", 1.77 / bal_max, "blue"),
                Cell("1.60x", 1.60 / bvm_max, "blue"),
                Cell("15.7x*", 1.0, "gray"),
                Cell("hot inner byte loop (use balanced-vm)", None),
            ],
        ),
        Row(
            "Suite v13 C++20 (--whole-program-lto)",
            [
                Cell("1.08x", 1.08 / bal_max, "blue", bold=True),
                Cell("1.12x", 1.12 / bvm_max, "blue", bold=True),
                Cell("1.12x", 1.12 / vmh_cap, "blue", bold=True),
                Cell("3.51x per-TU → 1.12x WP-LTO", None),
            ],
            highlight=True,
        ),
    ]

    return render_pill_table_svg(
        title="Runtime Overhead vs Plain -O2 / --release",
        subtitle_left="scaled per column · lower is faster (1.00x = plain) · blue = practical overhead · gray = hot inner-loop VM",
        subtitle_right="macOS ARM64 · Rust 1.101.0 · LLVM 23.1.6 · seed 42 · 5–7 runs median",
        columns=columns,
        rows=rows,
        footer_lines=[
            "All outputs verified bit-exact vs plain on unmodified OSS & C++20 workloads. *Unconstrained vm-hardened virtualizes tight inner loops (bars capped at 2.0x).",
            "For hot inner loops, use --preset balanced-vm, --vm-outline-loops (82x faster on mixed auth+loop), or PGO-guided lyra inspect --profdata.",
        ],
        label_col_w=316,
    )


def main() -> None:
    svg_to_png(build_blind_llm_eval(), ASSETS / "blind-llm-eval.png", zoom=2.0)
    svg_to_png(build_perf_benchmarks(), ASSETS / "perf-benchmarks.png", zoom=2.0)
    print("Rendered docs/assets/blind-llm-eval.png and docs/assets/perf-benchmarks.png")


if __name__ == "__main__":
    main()
