//! Semantic design tokens for Passkey Vault (Minimalism & Swiss Style).

use rune::Color;
use rune::color::hex;

fn c(code: &str) -> Color {
    hex(code).expect("valid hex color")
}

#[derive(Clone, Copy, Debug)]
pub struct Palette {
    pub bg: Color,
    pub surface: Color,
    pub surface_elevated: Color,
    pub muted_surface: Color,
    pub row_hover: Color,
    pub row_selected: Color,
    pub on_row_selected: Color,
    pub primary: Color,
    pub on_primary: Color,
    pub accent: Color,
    pub accent_soft: Color,
    pub destructive: Color,
    pub on_destructive: Color,
    pub info: Color,
    pub info_soft: Color,
    pub fg: Color,
    pub muted_fg: Color,
    pub border: Color,
    pub border_strong: Color,
    pub warning_soft: Color,
    pub warning_fg: Color,
}

impl Palette {
    pub fn for_mode(dark: bool) -> Self {
        if dark {
            Self {
                bg: c("#161618"),
                surface: c("#0E0E10"),
                surface_elevated: c("#161618"),
                muted_surface: c("#1E1E22"),
                row_hover: c("#222226"),
                row_selected: c("#28282E"),
                on_row_selected: c("#F2F2F5"),
                primary: c("#3B82F6"),
                on_primary: c("#FFFFFF"),
                accent: c("#10B981"),
                accent_soft: c("#10B981").alpha(0.14),
                destructive: c("#EF4444"),
                on_destructive: c("#FFFFFF"),
                info: c("#8E9099"),
                info_soft: Color::WHITE.alpha(0.06),
                fg: c("#F2F2F5"),
                muted_fg: c("#8A8A93"),
                border: Color::WHITE.alpha(0.08),
                border_strong: Color::WHITE.alpha(0.14),
                warning_soft: c("#F59E0B").alpha(0.15),
                warning_fg: c("#FBBF24"),
            }
        } else {
            Self {
                bg: c("#F2F3F5"),
                surface: c("#FFFFFF"),
                surface_elevated: c("#F8F9FA"),
                muted_surface: c("#E9EBEE"),
                row_hover: c("#E4E6EB"),
                row_selected: c("#E2E5EC"),
                on_row_selected: c("#111318"),
                primary: c("#2563EB"),
                on_primary: c("#FFFFFF"),
                accent: c("#059669"),
                accent_soft: c("#059669").alpha(0.12),
                destructive: c("#DC2626"),
                on_destructive: c("#FFFFFF"),
                info: c("#646B78"),
                info_soft: c("#64748B").alpha(0.10),
                fg: c("#111318"),
                muted_fg: c("#646B78"),
                border: c("#E2E5EA"),
                border_strong: c("#CDD2DC"),
                warning_soft: c("#D97706").alpha(0.12),
                warning_fg: c("#B45309"),
            }
        }
    }
}

pub mod space {
    pub const XS: f32 = 4.0;
    pub const SM: f32 = 8.0;
    pub const MD: f32 = 12.0;
    pub const LG: f32 = 16.0;
    pub const XL: f32 = 24.0;
}
