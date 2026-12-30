#!/usr/bin/env python3
"""Build docs/screenshots/linkedin-showcase.gif from the real app screenshots.

Composes a 1200x900 (4:3) LinkedIn-ready animated GIF showcasing egrix's
features using only the synthetic screenshots already captured in
docs/screenshots/. Needs Python 3 and Pillow.
"""

from __future__ import annotations

import pathlib
import sys
from PIL import Image, ImageDraw, ImageFont

W, H = 1200, 900

# Brand palette (matches assets/banner.svg and capture/capture.mjs)
BG = (10, 10, 10)
CARD_BG = (18, 20, 24)
SURFACE = (22, 24, 29)
BORDER = (38, 42, 50)
PEACH = (250, 178, 131)
RED = (224, 108, 117)
AMBER = (245, 167, 66)
GREEN = (127, 216, 143)
PURPLE = (157, 124, 216)
CYAN = (86, 212, 221)
TEXT = (240, 246, 252)
MUTED = (148, 158, 170)
DIM = (96, 106, 118)

# Pixel wordmark grid from assets/banner.svg (normalized from origin 72,84 cell 26)
WORDMARK_RECTS = [
    (0, 0, 4, 1), (5, 0, 4, 1), (10, 0, 3, 1), (14, 0, 1, 1), (16, 0, 1, 1), (18, 0, 1, 1),
    (0, 1, 1, 1), (3, 1, 1, 1), (5, 1, 1, 1), (8, 1, 1, 1), (10, 1, 1, 1), (16, 1, 1, 1), (18, 1, 1, 1),
    (0, 2, 4, 1), (5, 2, 4, 1), (10, 2, 1, 1), (14, 2, 1, 1), (17, 2, 1, 1),
    (0, 3, 1, 1), (8, 3, 1, 1), (10, 3, 1, 1), (14, 3, 1, 1), (16, 3, 1, 1), (18, 3, 1, 1),
    (0, 4, 4, 1), (5, 4, 4, 1), (10, 4, 1, 1), (14, 4, 1, 1), (16, 4, 1, 1), (18, 4, 1, 1),
]

FONT_CANDIDATES = {
    "sans_bold": [
        "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    ],
    "sans": [
        "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    ],
    "mono_bold": [
        "/usr/share/fonts/truetype/liberation/LiberationMono-Bold.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
    ],
    "mono": [
        "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    ],
}


def load_font(kind: str, size: int) -> ImageFont.FreeTypeFont:
    for path in FONT_CANDIDATES[kind]:
        if pathlib.Path(path).exists():
            return ImageFont.truetype(path, size)
    return ImageFont.load_default()


def draw_wordmark(draw: ImageDraw.ImageDraw, x: int, y: int, cell: int, color: tuple[int, int, int] = PEACH) -> int:
    for cx, cy, cw, ch in WORDMARK_RECTS:
        x0 = x + cx * cell
        y0 = y + cy * cell
        draw.rectangle([x0, y0, x0 + cw * cell - 1, y0 + ch * cell - 1], fill=color)
    return 19 * cell


def blend_color(a: tuple[int, int, int], b: tuple[int, int, int], t: float) -> tuple[int, int, int]:
    return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))


def draw_header_and_footer(
    img: Image.Image,
    step_idx: int,
    total_steps: int,
    tag: str,
    title: str,
    subtitle: str,
    accent: tuple[int, int, int],
) -> None:
    draw = ImageDraw.Draw(img)

    # Subtle top accent rule
    draw.rectangle([0, 0, W, 3], fill=accent)

    # Wordmark + meta on top left
    wm_w = draw_wordmark(draw, 48, 28, cell=4, color=PEACH)
    f_meta = load_font("mono", 14)
    draw.text((48 + wm_w + 18, 31), "|  100% OFFLINE · RUST CLI", font=f_meta, fill=DIM)

    # Step badge on top right
    f_badge = load_font("mono_bold", 14)
    badge_text = f"{step_idx + 1:02d} / {total_steps:02d}  ·  {tag}"
    bbox = draw.textbbox((0, 0), badge_text, font=f_badge)
    bw = bbox[2] - bbox[0] + 28
    bh = 30
    bx = W - 48 - bw
    by = 24
    pill_bg = blend_color(BG, accent, 0.14)
    pill_border = blend_color(BG, accent, 0.45)
    draw.rounded_rectangle([bx, by, bx + bw, by + bh], radius=6, fill=pill_bg, outline=pill_border, width=1)
    draw.text((bx + 14, by + 7), badge_text, font=f_badge, fill=accent)

    # Headline and subtitle
    f_title = load_font("sans_bold", 34)
    f_sub = load_font("sans", 19)
    draw.text((48, 72), title, font=f_title, fill=TEXT)
    draw.text((48, 116), subtitle, font=f_sub, fill=MUTED)

    # Segmented progress bar at bottom
    bar_y = 852
    bar_h = 4
    gap = 8
    total_w = W - 96
    seg_w = (total_w - gap * (total_steps - 1)) / total_steps
    for i in range(total_steps):
        sx0 = int(48 + i * (seg_w + gap))
        sx1 = int(sx0 + seg_w)
        if i == step_idx:
            col = accent
        elif i < step_idx:
            col = blend_color(BG, PEACH, 0.45)
        else:
            col = (34, 38, 46)
        draw.rounded_rectangle([sx0, bar_y, sx1, bar_y + bar_h], radius=2, fill=col)

    # Footer row
    f_foot = load_font("mono", 13)
    f_cta = load_font("mono_bold", 14)
    draw.text(
        (48, 866),
        "Claude Code · Codex · Gemini · Copilot · Antigravity · opencode",
        font=f_foot,
        fill=DIM,
    )
    cta_text = "cargo install egrix"
    cb = draw.textbbox((0, 0), cta_text, font=f_cta)
    draw.text((W - 48 - (cb[2] - cb[0]), 865), cta_text, font=f_cta, fill=PEACH)


def paste_rounded(base: Image.Image, overlay: Image.Image, box: tuple[int, int], radius: int = 10) -> None:
    mask = Image.new("L", overlay.size, 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, overlay.width - 1, overlay.height - 1], radius=radius, fill=255)
    base.paste(overlay, box, mask)


def make_screenshot_slide(
    shot_path: pathlib.Path,
    step_idx: int,
    total_steps: int,
    tag: str,
    title: str,
    subtitle: str,
    accent: tuple[int, int, int],
    crop_top: bool = False,
    badge_overlay: str | None = None,
) -> Image.Image:
    canvas = Image.new("RGB", (W, H), BG)
    draw_header_and_footer(canvas, step_idx, total_steps, tag, title, subtitle, accent)
    draw = ImageDraw.Draw(canvas)

    # Outer frame for the real screenshot
    fx0, fy0, fx1, fy1 = 44, 158, W - 44, 836
    fw = fx1 - fx0
    fh = fy1 - fy0
    frame_border = blend_color(BORDER, accent, 0.35)
    draw.rounded_rectangle([fx0, fy0, fx1, fy1], radius=12, fill=BG, outline=frame_border, width=2)

    # Load and fit real screenshot
    src = Image.open(shot_path).convert("RGB")
    pad = 8
    avail_w = fw - pad * 2
    avail_h = fh - pad * 2

    if crop_top:
        # Fit full height cleanly inside the frame so no heading is clipped at the bottom.
        scale = min(avail_w / src.width, avail_h / src.height)
        new_w = int(round(src.width * scale))
        new_h = int(round(src.height * scale))
        resized = src.resize((new_w, new_h), Image.Resampling.LANCZOS)
        # Fill inner frame with the report's own dark background so side margins blend seamlessly.
        inner_bg = src.getpixel((4, 4))
        draw.rounded_rectangle([fx0 + 2, fy0 + 2, fx1 - 2, fy1 - 2], radius=10, fill=inner_bg)
        px = fx0 + (fw - new_w) // 2
        py = fy0 + (fh - new_h) // 2
    else:
        scale = min(avail_w / src.width, avail_h / src.height)
        new_w = int(round(src.width * scale))
        new_h = int(round(src.height * scale))
        resized = src.resize((new_w, new_h), Image.Resampling.LANCZOS)
        px = fx0 + (fw - new_w) // 2
        py = fy0 + (fh - new_h) // 2

    paste_rounded(canvas, resized, (px, py), radius=8)

    # Optional action pill positioned cleanly in the lower-right empty area above the keymap
    if badge_overlay:
        f_ov = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf", 14)
        ob = draw.textbbox((0, 0), badge_overlay, font=f_ov)
        ow = ob[2] - ob[0] + 28
        oh = 34
        ox = fx1 - 44 - ow
        oy = fy1 - 92 - oh
        ov_bg = blend_color((14, 16, 20), accent, 0.18)
        draw.rounded_rectangle([ox, oy, ox + ow, oy + oh], radius=8, fill=ov_bg, outline=accent, width=2)
        draw.text((ox + 14, oy + 8), badge_overlay, font=f_ov, fill=TEXT)

    return canvas


def make_closing_slide(redact_path: pathlib.Path, step_idx: int, total_steps: int) -> Image.Image:
    canvas = Image.new("RGB", (W, H), BG)
    draw_header_and_footer(
        canvas,
        step_idx,
        total_steps,
        tag="PREVENT & SHARE",
        title="Stop the next leak before it hits disk",
        subtitle="Hook into your AI agents in real time, scrub logs before sharing, and enforce CI gates.",
        accent=CYAN,
    )
    draw = ImageDraw.Draw(canvas)

    # 1. Real redact.png screenshot card
    rx0, ry0, rx1, ry1 = 48, 162, W - 48, 336
    draw.rounded_rectangle([rx0, ry0, rx1, ry1], radius=12, fill=CARD_BG, outline=blend_color(BORDER, CYAN, 0.35), width=2)
    f_label = load_font("mono_bold", 14)
    draw.text((rx0 + 20, ry0 + 14), "egrix redact  ·  scrub credentials from any stdout / log", font=f_label, fill=CYAN)

    redact_img = Image.open(redact_path).convert("RGB")
    target_w = (rx1 - rx0) - 32
    scale = target_w / redact_img.width
    target_h = int(round(redact_img.height * scale))
    redact_resized = redact_img.resize((target_w, target_h), Image.Resampling.LANCZOS)
    paste_rounded(canvas, redact_resized, (rx0 + 16, ry0 + 44), radius=8)

    # 2. Two feature cards side by side
    cy0, cy1 = 362, 600
    mid_gap = 24
    cw = (W - 96 - mid_gap) // 2

    # Left card: Guard hooks
    lx0, lx1 = 48, 48 + cw
    draw.rounded_rectangle([lx0, cy0, lx1, cy1], radius=12, fill=CARD_BG, outline=BORDER, width=1)
    draw.rectangle([lx0, cy0 + 14, lx0 + 4, cy1 - 14], fill=AMBER)
    f_card_t = load_font("sans_bold", 22)
    f_card_b = load_font("sans", 16)
    f_code = load_font("mono", 15)
    f_code_b = load_font("mono_bold", 15)

    draw.text((lx0 + 24, cy0 + 20), "Prevent with egrix guard", font=f_card_t, fill=TEXT)
    draw.text((lx0 + 24, cy0 + 52), "Install native hooks in one command:", font=f_card_b, fill=MUTED)

    code_box_l = [lx0 + 24, cy0 + 86, lx1 - 24, cy0 + 158]
    draw.rounded_rectangle(code_box_l, radius=8, fill=BG, outline=BORDER, width=1)
    draw.text((lx0 + 38, cy0 + 98), "$ ", font=f_code_b, fill=CYAN)
    draw.text((lx0 + 56, cy0 + 98), "egrix guard claude --install", font=f_code, fill=TEXT)
    draw.text((lx0 + 38, cy0 + 126), "$ ", font=f_code_b, fill=CYAN)
    draw.text((lx0 + 56, cy0 + 126), "egrix guard --status", font=f_code, fill=TEXT)
    draw.text(
        (lx0 + 24, cy0 + 174),
        "Blocks secrets in prompts, denies .env reads,\nand redacts credentials in tool output.",
        font=f_card_b,
        fill=MUTED,
        spacing=6,
    )

    # Right card: Automate & Verify
    rx2_0, rx2_1 = lx1 + mid_gap, W - 48
    draw.rounded_rectangle([rx2_0, cy0, rx2_1, cy1], radius=12, fill=CARD_BG, outline=BORDER, width=1)
    draw.rectangle([rx2_0, cy0 + 14, rx2_0 + 4, cy1 - 14], fill=GREEN)

    draw.text((rx2_0 + 24, cy0 + 20), "Verify & automate in CI", font=f_card_t, fill=TEXT)
    draw.text((rx2_0 + 24, cy0 + 52), "JSON, SARIF, HTML reports & team baselines:", font=f_card_b, fill=MUTED)

    code_box_r = [rx2_0 + 24, cy0 + 86, rx2_1 - 24, cy0 + 158]
    draw.rounded_rectangle(code_box_r, radius=8, fill=BG, outline=BORDER, width=1)
    draw.text((rx2_0 + 38, cy0 + 98), "$ ", font=f_code_b, fill=GREEN)
    draw.text((rx2_0 + 56, cy0 + 98), "egrix scan --sarif > results.sarif", font=f_code, fill=TEXT)
    draw.text((rx2_0 + 38, cy0 + 126), "$ ", font=f_code_b, fill=GREEN)
    draw.text((rx2_0 + 56, cy0 + 126), "egrix verify   # check live at provider", font=f_code, fill=TEXT)
    draw.text(
        (rx2_0 + 24, cy0 + 174),
        "Zero network calls during scan. Masking keeps\na local backup with one-key undo.",
        font=f_card_b,
        fill=MUTED,
        spacing=6,
    )

    # 3. Bottom CTA banner
    by0, by1 = 626, 824
    cta_bg = blend_color(CARD_BG, PEACH, 0.06)
    draw.rounded_rectangle([48, by0, W - 48, by1], radius=14, fill=cta_bg, outline=blend_color(BORDER, PEACH, 0.55), width=2)

    draw_wordmark(draw, 84, by0 + 48, cell=10, color=PEACH)
    f_tag = load_font("sans", 18)
    draw.text((84, by0 + 114), "Open-source · MIT License · Rust 1.88+", font=f_tag, fill=MUTED)

    # Command box on right side of CTA
    cmd_x0, cmd_y0, cmd_x1, cmd_y1 = 560, by0 + 36, W - 84, by0 + 112
    draw.rounded_rectangle([cmd_x0, cmd_y0, cmd_x1, cmd_y1], radius=10, fill=BG, outline=PEACH, width=2)
    f_cmd = load_font("mono_bold", 24)
    draw.text((cmd_x0 + 24, cmd_y0 + 24), "$ ", font=f_cmd, fill=PEACH)
    draw.text((cmd_x0 + 54, cmd_y0 + 24), "cargo install egrix && egrix", font=f_cmd, fill=TEXT)

    f_url = load_font("mono", 17)
    draw.text((cmd_x0 + 4, cmd_y1 + 18), "github.com/juninmd/egrix", font=f_url, fill=PEACH)
    draw.text((cmd_x0 + 278, cmd_y1 + 18), "·  crates.io/crates/egrix", font=f_url, fill=MUTED)

    return canvas


def quantize_frame(img: Image.Image, colors: int = 128) -> Image.Image:
    return img.quantize(colors=colors, method=Image.Quantize.FASTOCTREE, dither=Image.Dither.NONE)


def main() -> None:
    here = pathlib.Path(__file__).resolve().parent
    shots_dir = here.parent
    out_path = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else shots_dir / "linkedin-showcase.gif"

    total_steps = 7
    slides: list[tuple[Image.Image, int]] = [
        (
            make_screenshot_slide(
                shots_dir / "dashboard-summary.png",
                step_idx=0,
                total_steps=total_steps,
                tag="SCAN",
                title="What did your AI agents leak?",
                subtitle="Offline scan across Claude Code, Codex, Gemini, Copilot, Antigravity & opencode.",
                accent=PEACH,
            ),
            2800,
        ),
        (
            make_screenshot_slide(
                shots_dir / "dashboard-secrets.png",
                step_idx=1,
                total_steps=total_steps,
                tag="SECRETS",
                title="63 credential rules, grouped by repository",
                subtitle="GitHub, AWS, Stripe, Slack, DB URIs & custom rules — always redacted by default.",
                accent=RED,
            ),
            2800,
        ),
        (
            make_screenshot_slide(
                shots_dir / "dashboard-transcript.png",
                step_idx=2,
                total_steps=total_steps,
                tag="CONTEXT",
                title="Inspect the exact transcript line",
                subtitle="Read-only redacted excerpt showing file path, line number, agent, repo & date.",
                accent=AMBER,
            ),
            2600,
        ),
        (
            make_screenshot_slide(
                shots_dir / "dashboard-egress.png",
                step_idx=3,
                total_steps=total_steps,
                tag="EGRESS",
                title="See every external host your agents talked to",
                subtitle="Flags raw IPs, tunnels, paste sites & file drops; allow or deny unknown domains.",
                accent=RED,
            ),
            2800,
        ),
        (
            make_screenshot_slide(
                shots_dir / "dashboard-rotate.png",
                step_idx=4,
                total_steps=total_steps,
                tag="RESOLVE",
                title="Fix a leak in three keys: o · t · m",
                subtitle="Open the provider's rotation page directly from the dashboard — never sends the secret.",
                accent=AMBER,
                badge_overlay="[ o ] Open provider rotation page",
            ),
            2000,
        ),
        (
            make_screenshot_slide(
                shots_dir / "dashboard-secrets-resolved.png",
                step_idx=4,
                total_steps=total_steps,
                tag="RESOLVE",
                title="Rotated & masked on disk — with backup & undo",
                subtitle="A secret is resolved only when rotated (t) and masked (m) in the local transcript.",
                accent=GREEN,
                badge_overlay="[✓] Rotated  [✓] Masked  →  Resolved",
            ),
            2600,
        ),
        (
            make_screenshot_slide(
                shots_dir / "html-report.png",
                step_idx=5,
                total_steps=total_steps,
                tag="REPORT",
                title="Shareable, redacted HTML exposure reports",
                subtitle="Run egrix scan --html for a self-contained report with one-click rotation links.",
                accent=PURPLE,
                crop_top=True,
            ),
            2800,
        ),
        (
            make_closing_slide(
                shots_dir / "redact.png",
                step_idx=6,
                total_steps=total_steps,
            ),
            3400,
        ),
    ]

    # Build frame sequence with short 2-frame smooth cross-dissolves between slides
    frames: list[Image.Image] = []
    durations: list[int] = []

    for idx, (img, dur) in enumerate(slides):
        frames.append(quantize_frame(img))
        durations.append(dur)

        nxt = slides[(idx + 1) % len(slides)][0]
        for alpha in (0.35, 0.70):
            blended = Image.blend(img, nxt, alpha)
            frames.append(quantize_frame(blended))
            durations.append(65)

    frames[0].save(
        out_path,
        save_all=True,
        append_images=frames[1:],
        duration=durations,
        loop=0,
        optimize=True,
    )
    size_kb = out_path.stat().st_size / 1024
    print(f"Wrote {out_path} ({W}x{H}, {len(frames)} frames, {sum(durations)/1000:.1f}s, {size_kb:.1f} KB)")


if __name__ == "__main__":
    main()
