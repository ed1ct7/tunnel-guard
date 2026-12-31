//! Include as a module in wskit-settings or wskit-shell with wskit-design as a dependency.
//! The caller owns Windows High Contrast detection (`GetSysColor`) and visual-effect capability.
use wskit_design::{Appearance, Environment, Material, Preset, SurfaceStyle, Theme};
use wskit_ui_win::{DensityMetrics, DesignTokens, ThemePalette};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MappedTheme {
    pub tokens: DesignTokens,
    pub palette: ThemePalette,
    pub density: DensityMetrics,
    pub material: Material,
    pub surface_style: SurfaceStyle,
    pub motion: bool,
}

fn shift_rgb(rgb: (u8, u8, u8), delta: i16) -> (u8, u8, u8) {
    let ch = |c: u8| (i16::from(c) + delta).clamp(0, 255) as u8;
    (ch(rgb.0), ch(rgb.1), ch(rgb.2))
}

/// Maps `wskit-design` theme into `wskit-ui-win` tokens, palette, density metrics,
/// material and motion. Live Windows High Contrast (`GetSysColor`) always wins.
pub fn map_with_density(
    theme: Theme,
    mut tokens: DesignTokens,
    mut palette: ThemePalette,
    mut density: DensityMetrics,
) -> MappedTheme {
    if palette.is_high_contrast
        || tokens.is_high_contrast
        || matches!(theme.material, Material::SystemContrast)
    {
        return MappedTheme {
            tokens,
            palette,
            density,
            material: Material::SystemContrast,
            surface_style: theme.surface_style,
            motion: false,
        };
    }

    let p = theme.palette;
    let same_polarity = palette.is_dark == !p.light;
    let use_gradient = matches!(theme.surface_style, SurfaceStyle::Glass)
        || (theme.preset == Preset::Graphite
            && !matches!(
                theme.surface_style,
                SurfaceStyle::Flat | SurfaceStyle::Outline
            ));
    let is_flat_shadow = matches!(
        theme.surface_style,
        SurfaceStyle::Flat | SurfaceStyle::Outline
    ) || matches!(theme.preset, Preset::Oled | Preset::Contrast);

    let bg = p.canvas.rgb();
    let default_shadow = if p.light { (15, 23, 42) } else { (8, 10, 14) };
    let shadow = if is_flat_shadow {
        if matches!(theme.preset, Preset::Oled | Preset::Contrast) {
            (0, 0, 0)
        } else {
            bg
        }
    } else if same_polarity && palette.shadow != (0, 0, 0) {
        palette.shadow
    } else {
        default_shadow
    };
    let (bg_grad_top, bg_grad_bottom) = if use_gradient {
        if p.light {
            (shift_rgb(bg, 3), shift_rgb(bg, -12))
        } else {
            (shift_rgb(bg, 7), shift_rgb(bg, -3))
        }
    } else {
        (bg, bg)
    };

    palette.bg = bg;
    palette.surface = p.paper.rgb();
    palette.surface_elevated = p.control.rgb();
    palette.surface_hover = p.hover.rgb();
    palette.surface_active = p.surface_active.rgb();
    palette.text_primary = p.text.rgb();
    palette.text_secondary = p.sub.rgb();
    palette.text_disabled = p.text_disabled.rgb();
    palette.accent = p.accent.rgb();
    palette.accent_text = p.on_accent.rgb();
    palette.success = p.ok.rgb();
    palette.warning = p.warn.rgb();
    palette.danger = p.danger.rgb();
    palette.border = p.edge.rgb();
    palette.border_highlight = p.outline.rgb();
    palette.focus_ring = p.accent.rgb();
    palette.is_dark = !p.light;
    palette.shadow = shadow;

    tokens.bg = palette.bg;
    tokens.bg_grad_top = bg_grad_top;
    tokens.bg_grad_bottom = bg_grad_bottom;
    tokens.surface = palette.surface;
    tokens.surface_elevated = palette.surface_elevated;
    tokens.surface_hover = palette.surface_hover;
    tokens.surface_selected = palette.surface_active;
    tokens.text_primary = palette.text_primary;
    tokens.text_secondary = palette.text_secondary;
    tokens.text_disabled = palette.text_disabled;
    tokens.accent = palette.accent;
    tokens.accent_text = palette.accent_text;
    tokens.success = palette.success;
    tokens.warning = palette.warning;
    tokens.error = palette.danger;
    tokens.border = palette.border;
    tokens.border_highlight = palette.border_highlight;
    tokens.shadow = palette.shadow;
    tokens.is_dark = palette.is_dark;
    tokens.corner_radius = theme.radius as f32;
    tokens.corner_radius_lg = if theme.radius == 0 {
        0.0
    } else {
        wskit_design::PANEL_RADIUS as f32
    };
    tokens.font_size.body = wskit_design::BODY as f32;
    tokens.font_size.caption = wskit_design::CAPTION as f32;
    tokens.font_size.section = wskit_design::SECTION as f32;
    tokens.font_size.heading = wskit_design::TITLE as f32;
    tokens.spacing.xs = wskit_design::SPACE[1] as f32;
    tokens.spacing.sm = theme.metrics.gap as f32;
    tokens.spacing.md = theme.metrics.inline as f32;
    tokens.spacing.lg = wskit_design::SPACE[4] as f32;
    tokens.spacing.xl = theme.metrics.gutter as f32;

    density.row_height_dp = theme.metrics.row as f32;
    density.font_dp = wskit_design::BODY as f32;
    density.caption_font_dp = wskit_design::CAPTION as f32;
    density.gap_dp = theme.metrics.gap as f32;
    density.radius_dp = theme.radius as f32;

    MappedTheme {
        tokens,
        palette,
        density,
        material: theme.material,
        surface_style: theme.surface_style,
        motion: theme.motion,
    }
}

/// Backward-compatible projection returning `(DesignTokens, ThemePalette)`.
/// Prefer `map_with_density` to also update `DensityMetrics`, `Material` and `motion`.
pub fn map(
    theme: Theme,
    tokens: DesignTokens,
    palette: ThemePalette,
) -> (DesignTokens, ThemePalette) {
    let default_density =
        DensityMetrics::for_density(if theme.metrics.control <= wskit_design::SMALL {
            wskit_contracts::Density::Compact
        } else {
            wskit_contracts::Density::Normal
        });
    let mapped = map_with_density(theme, tokens, palette, default_density);
    (mapped.tokens, mapped.palette)
}

pub fn parse(json: &str, environment: Environment) -> Result<Theme, String> {
    Appearance::parse(json)?.resolve(environment)
}
