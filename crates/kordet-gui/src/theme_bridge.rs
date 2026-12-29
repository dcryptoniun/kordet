//! Bridges `kordet-theme` design tokens into GPUI `Hsla` colors.

use gpui_kit::{Hsla, Rgba, hsla};
use kordet_theme::{KordetTheme, parse_hex_rgba};

/// Pre-converted GPU-ready palette derived from a [`KordetTheme`].
#[derive(Debug, Clone)]
pub struct ResolvedPalette {
    pub bg: Hsla,
    pub surface: Hsla,
    pub surface_elevated: Hsla,
    pub border: Hsla,
    pub text_primary: Hsla,
    pub text_secondary: Hsla,
    pub text_muted: Hsla,
    pub accent: Hsla,
    pub accent_soft: Hsla,
    pub success: Hsla,
    #[allow(dead_code)]
    pub warning: Hsla,
    pub danger: Hsla,
    pub lanes: Vec<Hsla>,
}

impl ResolvedPalette {
    pub fn from_theme(theme: &KordetTheme) -> Self {
        let lanes = theme
            .colors
            .braid_lanes
            .iter()
            .map(|c| hex_to_hsla(c))
            .collect();
        Self {
            bg: hex_to_hsla(&theme.colors.background),
            surface: hex_to_hsla(&theme.colors.surface),
            surface_elevated: hex_to_hsla(&theme.colors.surface_elevated),
            border: hex_to_hsla(&theme.colors.border),
            text_primary: hex_to_hsla(&theme.colors.text_primary),
            text_secondary: hex_to_hsla(&theme.colors.text_secondary),
            text_muted: hex_to_hsla(&theme.colors.text_muted),
            accent: hex_to_hsla(&theme.colors.accent),
            accent_soft: hex_to_hsla(&theme.colors.accent_soft),
            success: hex_to_hsla(&theme.colors.success),
            warning: hex_to_hsla(&theme.colors.warning),
            danger: hex_to_hsla(&theme.colors.danger),
            lanes,
        }
    }

    pub fn lane_color(&self, lane: usize) -> Hsla {
        if self.lanes.is_empty() {
            self.accent
        } else {
            self.lanes[lane % self.lanes.len()]
        }
    }
}

pub fn hex_to_hsla(hex: &str) -> Hsla {
    let (r, g, b, a) = parse_hex_rgba(hex).unwrap_or((0x0E, 0x10, 0x14, 0xFF));
    let rgba = Rgba {
        r: f32::from(r) / 255.0,
        g: f32::from(g) / 255.0,
        b: f32::from(b) / 255.0,
        a: f32::from(a) / 255.0,
    };
    let out: Hsla = rgba.into();
    let _ = hsla;
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_palette_converts_obsidian_and_paper() {
        let dark = ResolvedPalette::from_theme(&KordetTheme::obsidian());
        let light = ResolvedPalette::from_theme(&KordetTheme::paper());
        assert_eq!(dark.lanes.len(), 8);
        assert_eq!(light.lanes.len(), 8);
        assert!(dark.bg.l < light.bg.l);
    }
}
