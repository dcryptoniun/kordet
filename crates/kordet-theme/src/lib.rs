//! Design tokens, built-in themes (`Obsidian`, `Paper`, `Nordic Slate`, `Tokyo Night`,
//! `High-Contrast`), and custom JSON theme loader (`~/.config/kordet/themes/`).

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ThemeError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid hex color '{0}' (expected #RRGGBB or #RRGGBBAA)")]
    InvalidColor(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    Dark,
    Light,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThemeColors {
    pub background: String,
    pub surface: String,
    pub surface_elevated: String,
    pub border: String,
    pub text_primary: String,
    pub text_secondary: String,
    pub text_muted: String,
    pub accent: String,
    pub accent_soft: String,
    pub success: String,
    pub warning: String,
    pub danger: String,
    /// Lane colors used by the GPUI Braided Stream Visualizer.
    pub braid_lanes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThemeTypography {
    pub ui_font: String,
    pub mono_font: String,
    pub base_size_px: f32,
    pub heading_size_px: f32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThemeMotion {
    pub dropzone_hover_scale: f32,
    pub spring_stiffness: f32,
    pub spring_damping: f32,
    pub pulse_period_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KordetTheme {
    pub id: String,
    pub name: String,
    pub mode: ThemeMode,
    pub colors: ThemeColors,
    pub typography: ThemeTypography,
    pub motion: ThemeMotion,
}

impl KordetTheme {
    /// Validates every hex color token inside the theme.
    pub fn validate(&self) -> Result<(), ThemeError> {
        let fields = [
            &self.colors.background,
            &self.colors.surface,
            &self.colors.surface_elevated,
            &self.colors.border,
            &self.colors.text_primary,
            &self.colors.text_secondary,
            &self.colors.text_muted,
            &self.colors.accent,
            &self.colors.accent_soft,
            &self.colors.success,
            &self.colors.warning,
            &self.colors.danger,
        ];
        for c in fields.into_iter().chain(self.colors.braid_lanes.iter()) {
            parse_hex_rgba(c)?;
        }
        Ok(())
    }

    /// Default dark theme: **Kordet Obsidian** (`#0E1014`, `#161920`, `#262B36`, `#F59E0B`).
    pub fn obsidian() -> Self {
        Self {
            id: "kordet-obsidian".into(),
            name: "Kordet Obsidian".into(),
            mode: ThemeMode::Dark,
            colors: ThemeColors {
                background: "#0E1014".into(),
                surface: "#161920".into(),
                surface_elevated: "#1D212B".into(),
                border: "#262B36".into(),
                text_primary: "#F3F4F6".into(),
                text_secondary: "#C4CBD6".into(),
                text_muted: "#7B8494".into(),
                accent: "#F59E0B".into(),
                accent_soft: "#F59E0B26".into(),
                success: "#22C55E".into(),
                warning: "#F59E0B".into(),
                danger: "#EF4444".into(),
                braid_lanes: vec![
                    "#F59E0B".into(),
                    "#FB923C".into(),
                    "#FBBF24".into(),
                    "#D97706".into(),
                    "#F97316".into(),
                    "#EAB308".into(),
                    "#EA580C".into(),
                    "#FCD34D".into(),
                ],
            },
            typography: default_typography(),
            motion: default_motion(),
        }
    }

    /// Default light theme: **Kordet Paper** (`#F8F9FA`, `#FFFFFF`, `#111827`, `#4F46E5`).
    pub fn paper() -> Self {
        Self {
            id: "kordet-paper".into(),
            name: "Kordet Paper".into(),
            mode: ThemeMode::Light,
            colors: ThemeColors {
                background: "#F8F9FA".into(),
                surface: "#FFFFFF".into(),
                surface_elevated: "#F1F3F5".into(),
                border: "#E2E6EC".into(),
                text_primary: "#111827".into(),
                text_secondary: "#374151".into(),
                text_muted: "#6B7280".into(),
                accent: "#4F46E5".into(),
                accent_soft: "#4F46E51A".into(),
                success: "#16A34A".into(),
                warning: "#D97706".into(),
                danger: "#DC2626".into(),
                braid_lanes: vec![
                    "#4F46E5".into(),
                    "#6366F1".into(),
                    "#4338CA".into(),
                    "#7C3AED".into(),
                    "#2563EB".into(),
                    "#818CF8".into(),
                    "#3B82F6".into(),
                    "#6D28D9".into(),
                ],
            },
            typography: default_typography(),
            motion: default_motion(),
        }
    }

    /// Built-in cool dark theme: **Nordic Slate**.
    pub fn nordic_slate() -> Self {
        Self {
            id: "nordic-slate".into(),
            name: "Nordic Slate".into(),
            mode: ThemeMode::Dark,
            colors: ThemeColors {
                background: "#1B212A".into(),
                surface: "#232A36".into(),
                surface_elevated: "#2C3442".into(),
                border: "#3B4454".into(),
                text_primary: "#E5E9F0".into(),
                text_secondary: "#C4CDD8".into(),
                text_muted: "#8792A2".into(),
                accent: "#88C0D0".into(),
                accent_soft: "#88C0D026".into(),
                success: "#A3BE8C".into(),
                warning: "#EBCB8B".into(),
                danger: "#BF616A".into(),
                braid_lanes: vec![
                    "#88C0D0".into(),
                    "#81A1C1".into(),
                    "#8FBCBB".into(),
                    "#5E81AC".into(),
                    "#A3BE8C".into(),
                    "#88C0D0".into(),
                    "#81A1C1".into(),
                    "#8FBCBB".into(),
                ],
            },
            typography: default_typography(),
            motion: default_motion(),
        }
    }

    /// Built-in neon-midnight theme: **Tokyo Night**.
    pub fn tokyo_night() -> Self {
        Self {
            id: "tokyo-night".into(),
            name: "Tokyo Night".into(),
            mode: ThemeMode::Dark,
            colors: ThemeColors {
                background: "#1A1B26".into(),
                surface: "#24283B".into(),
                surface_elevated: "#2F354D".into(),
                border: "#3B4261".into(),
                text_primary: "#C0CAF5".into(),
                text_secondary: "#A9B1D6".into(),
                text_muted: "#6B7499".into(),
                accent: "#7AA2F7".into(),
                accent_soft: "#7AA2F726".into(),
                success: "#9ECE6A".into(),
                warning: "#E0AF68".into(),
                danger: "#F7768E".into(),
                braid_lanes: vec![
                    "#7AA2F7".into(),
                    "#BB9AF7".into(),
                    "#7DCFFF".into(),
                    "#2AC3DE".into(),
                    "#9ECE6A".into(),
                    "#E0AF68".into(),
                    "#FF9E64".into(),
                    "#F7768E".into(),
                ],
            },
            typography: default_typography(),
            motion: default_motion(),
        }
    }

    /// Built-in accessibility theme: **High-Contrast**.
    pub fn high_contrast() -> Self {
        Self {
            id: "high-contrast".into(),
            name: "High-Contrast".into(),
            mode: ThemeMode::Dark,
            colors: ThemeColors {
                background: "#000000".into(),
                surface: "#0D0D0D".into(),
                surface_elevated: "#1A1A1A".into(),
                border: "#FFFFFF".into(),
                text_primary: "#FFFFFF".into(),
                text_secondary: "#F5F5F5".into(),
                text_muted: "#CCCCCC".into(),
                accent: "#FFD400".into(),
                accent_soft: "#FFD40033".into(),
                success: "#00FF6A".into(),
                warning: "#FFD400".into(),
                danger: "#FF4D4D".into(),
                braid_lanes: vec![
                    "#FFD400".into(),
                    "#00E5FF".into(),
                    "#00FF6A".into(),
                    "#FFFFFF".into(),
                    "#FFD400".into(),
                    "#00E5FF".into(),
                    "#00FF6A".into(),
                    "#FFFFFF".into(),
                ],
            },
            typography: default_typography(),
            motion: default_motion(),
        }
    }
}

fn default_typography() -> ThemeTypography {
    ThemeTypography {
        ui_font: "Inter".into(),
        mono_font: "JetBrains Mono".into(),
        base_size_px: 14.0,
        heading_size_px: 22.0,
    }
}

fn default_motion() -> ThemeMotion {
    ThemeMotion {
        dropzone_hover_scale: 1.02,
        spring_stiffness: 320.0,
        spring_damping: 26.0,
        pulse_period_ms: 1400,
    }
}

/// Returns all 5 built-in themes.
pub fn builtin_themes() -> Vec<KordetTheme> {
    vec![
        KordetTheme::obsidian(),
        KordetTheme::paper(),
        KordetTheme::nordic_slate(),
        KordetTheme::tokyo_night(),
        KordetTheme::high_contrast(),
    ]
}

/// Default directory for user-supplied JSON themes (`~/.config/kordet/themes/`).
pub fn default_themes_dir() -> PathBuf {
    if let Some(proj) = ProjectDirs::from("com", "mayank", "kordet") {
        proj.config_dir().join("themes")
    } else {
        PathBuf::from(".kordet/themes")
    }
}

/// Loads all valid custom JSON themes from `dir` and merges them after built-in themes.
pub fn load_all_themes(dir: &Path) -> Vec<KordetTheme> {
    let mut themes = builtin_themes();
    let Ok(entries) = fs::read_dir(dir) else {
        return themes;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(&path)
            && let Ok(theme) = serde_json::from_str::<KordetTheme>(&raw)
            && theme.validate().is_ok()
        {
            themes.retain(|t| t.id != theme.id);
            themes.push(theme);
        }
    }
    themes
}

/// Resolves a theme by ID, falling back to `Kordet Obsidian`.
pub fn resolve_theme(id: &str, custom_dir: &Path) -> KordetTheme {
    load_all_themes(custom_dir)
        .into_iter()
        .find(|t| t.id.eq_ignore_ascii_case(id) || t.name.eq_ignore_ascii_case(id))
        .unwrap_or_else(KordetTheme::obsidian)
}

/// Parses `#RRGGBB` or `#RRGGBBAA` into `(r, g, b, a)` bytes.
pub fn parse_hex_rgba(hex: &str) -> Result<(u8, u8, u8, u8), ThemeError> {
    let raw = hex.trim().trim_start_matches('#');
    if raw.len() != 6 && raw.len() != 8 {
        return Err(ThemeError::InvalidColor(hex.to_string()));
    }
    let r = u8::from_str_radix(&raw[0..2], 16)
        .map_err(|_| ThemeError::InvalidColor(hex.to_string()))?;
    let g = u8::from_str_radix(&raw[2..4], 16)
        .map_err(|_| ThemeError::InvalidColor(hex.to_string()))?;
    let b = u8::from_str_radix(&raw[4..6], 16)
        .map_err(|_| ThemeError::InvalidColor(hex.to_string()))?;
    let a = if raw.len() == 8 {
        u8::from_str_radix(&raw[6..8], 16).map_err(|_| ThemeError::InvalidColor(hex.to_string()))?
    } else {
        255
    };
    Ok((r, g, b, a))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_all_builtin_themes_valid() {
        let themes = builtin_themes();
        assert_eq!(themes.len(), 5);
        for t in themes {
            t.validate().unwrap();
        }
    }

    #[test]
    fn test_custom_json_theme_loading() {
        let dir = tempfile::tempdir().unwrap();
        let mut custom = KordetTheme::obsidian();
        custom.id = "studio-copper".into();
        custom.name = "Studio Copper".into();
        custom.colors.accent = "#D97706".into();
        let json = serde_json::to_string_pretty(&custom).unwrap();
        fs::write(dir.path().join("studio-copper.json"), json).unwrap();

        let loaded = resolve_theme("studio-copper", dir.path());
        assert_eq!(loaded.name, "Studio Copper");
        assert_eq!(loaded.colors.accent, "#D97706");
    }

    #[test]
    fn test_invalid_color_rejected() {
        assert!(parse_hex_rgba("not-a-color").is_err());
        assert_eq!(parse_hex_rgba("#F59E0B").unwrap(), (0xF5, 0x9E, 0x0B, 0xFF));
        assert_eq!(
            parse_hex_rgba("#F59E0B26").unwrap(),
            (0xF5, 0x9E, 0x0B, 0x26)
        );
    }
}
