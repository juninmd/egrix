//! The dashboard's palette, and how it degrades on terminals with fewer colors.
//! Drawing uses the truecolor names below; `adapt` rewrites the finished frame.

use ratatui::buffer::Buffer;
use ratatui::style::Color;
use std::sync::OnceLock;

const fn hex(rgb: u32) -> Color {
    Color::Rgb((rgb >> 16) as u8, (rgb >> 8) as u8, rgb as u8)
}

/// The screen, then surfaces raised above it: panels and input fields.
pub const BASE: Color = hex(0x0a0a0a);
pub const PANEL: Color = hex(0x141414);
pub const ELEMENT: Color = hex(0x1e1e1e);
/// Bars and other decoration, never text that has to be read.
pub const LINE: Color = hex(0x484848);
pub const TEXT: Color = hex(0xeeeeee);
pub const MUTED: Color = hex(0x8a8a8a);
/// Brand, selection and the active tab.
pub const ACCENT: Color = hex(0xfab283);
/// Group titles.
pub const GROUP: Color = hex(0x9d7cd8);
pub const BAD: Color = hex(0xe06c75);
pub const WARN: Color = hex(0xf5a742);
pub const GOOD: Color = hex(0x7fd88f);

/// Each color with its closest xterm-256 index and its 16-color stand-in.
const FALLBACK: [(Color, u8, Color); 11] = [
    (BASE, 232, Color::Reset),
    (PANEL, 233, Color::Reset),
    (ELEMENT, 234, Color::Reset),
    (LINE, 238, Color::DarkGray),
    (TEXT, 255, Color::Reset),
    (MUTED, 245, Color::DarkGray),
    (ACCENT, 216, Color::Cyan),
    (GROUP, 140, Color::Magenta),
    (BAD, 168, Color::Red),
    (WARN, 215, Color::Yellow),
    (GOOD, 114, Color::Green),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Depth {
    True,
    Indexed,
    Basic,
}

/// How many colors this terminal shows, from the variables terminals set.
pub fn depth() -> Depth {
    static DEPTH: OnceLock<Depth> = OnceLock::new();
    *DEPTH.get_or_init(|| {
        let var = |name| std::env::var(name).unwrap_or_default();
        // https://no-color.org: crossterm drops every color, backgrounds too.
        if !var("NO_COLOR").is_empty() {
            return Depth::Basic;
        }
        depth_from(&var("COLORTERM"), &var("TERM"), cfg!(windows))
    })
}

/// Without `COLORTERM` the 256-color palette is the safe choice: macOS Terminal
/// and most SSH sessions would show 24-bit colors wrong.
fn depth_from(colorterm: &str, term: &str, windows: bool) -> Depth {
    if matches!(colorterm, "truecolor" | "24bit") || (windows && term.is_empty()) || term.ends_with("-direct") {
        Depth::True
    } else if term.contains("256color") || matches!(term, "alacritty" | "xterm-kitty" | "xterm-ghostty" | "foot" | "wezterm") {
        Depth::Indexed
    } else {
        Depth::Basic
    }
}

/// Rewrite the palette's colors in a drawn frame to what the terminal can show.
pub fn adapt(buffer: &mut Buffer, depth: Depth) {
    if depth == Depth::True {
        return;
    }
    for cell in &mut buffer.content {
        let on_surface = matches!(cell.bg, BASE | PANEL | ELEMENT);
        for (color, is_text) in [(&mut cell.fg, true), (&mut cell.bg, false)] {
            let Some((_, index, basic)) = FALLBACK.iter().find(|(c, ..)| c == color) else { continue };
            *color = match depth {
                Depth::Indexed => Color::Indexed(*index),
                // Dark text on a highlight must not become the terminal's default.
                _ if is_text && !on_surface => Color::Black,
                _ => *basic,
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::layout::Rect;
    use ratatui::style::Style;

    #[test]
    fn color_depth_follows_what_the_terminal_announces() {
        assert_eq!(depth_from("truecolor", "xterm-256color", false), Depth::True);
        assert_eq!(depth_from("", "xterm-256color", false), Depth::Indexed);
        assert_eq!(depth_from("", "linux", false), Depth::Basic);
        assert_eq!(depth_from("", "", true), Depth::True);
    }

    #[test]
    fn a_highlight_stays_readable_with_16_colors() {
        let mut buffer = Buffer::empty(Rect::new(0, 0, 2, 1));
        buffer[(0, 0)].set_style(Style::new().fg(BASE).bg(ACCENT));
        buffer[(1, 0)].set_style(Style::new().fg(TEXT).bg(PANEL));
        adapt(&mut buffer, Depth::Basic);
        assert_eq!((buffer[(0, 0)].fg, buffer[(0, 0)].bg), (Color::Black, Color::Cyan));
        assert_eq!((buffer[(1, 0)].fg, buffer[(1, 0)].bg), (Color::Reset, Color::Reset));
    }
}
