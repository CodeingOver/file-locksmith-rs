//! Windows 11 Fluent-inspired Dark and Light visual themes for egui.

use egui::{Color32, CornerRadius, Stroke, Style, Visuals};

#[derive(Debug, Clone, Copy)]
pub struct FluentPalette {
    pub canvas: Color32,
    pub surface: Color32,
    pub surface_alt: Color32,
    pub border: Color32,
    pub text_primary: Color32,
    pub text_secondary: Color32,
    pub accent: Color32,
    pub accent_text: Color32,
    pub banner_bg: Color32,
    pub banner_border: Color32,
    pub warning_bg: Color32,
    pub warning_text: Color32,
    pub danger_bg: Color32,
    pub danger_text: Color32,
    pub success_text: Color32,
    pub chip_bg: Color32,
}

impl FluentPalette {
    pub fn dark() -> Self {
        Self {
            canvas: Color32::from_rgb(32, 32, 32),      // #202020 Mica base
            surface: Color32::from_rgb(43, 43, 43),     // #2B2B2B Card layer
            surface_alt: Color32::from_rgb(52, 52, 52), // #343434 Elevated control
            border: Color32::from_rgb(64, 64, 64),      // #404040 Hairline stroke
            text_primary: Color32::from_rgb(243, 243, 243), // #F3F3F3
            text_secondary: Color32::from_rgb(168, 168, 168),
            accent: Color32::from_rgb(96, 205, 255), // #60CDFF Win11 Dark Accent
            accent_text: Color32::from_rgb(16, 16, 16),
            banner_bg: Color32::from_rgb(39, 52, 66),
            banner_border: Color32::from_rgb(66, 110, 148),
            warning_bg: Color32::from_rgb(67, 53, 25),
            warning_text: Color32::from_rgb(252, 225, 0),
            danger_bg: Color32::from_rgb(196, 43, 28), // #C42B1C Fluent Critical
            danger_text: Color32::from_rgb(255, 153, 164),
            success_text: Color32::from_rgb(108, 203, 95),
            chip_bg: Color32::from_rgb(56, 56, 56),
        }
    }

    pub fn light() -> Self {
        Self {
            canvas: Color32::from_rgb(243, 243, 243), // #F3F3F3 Mica base
            surface: Color32::from_rgb(255, 255, 255), // #FFFFFF Card layer
            surface_alt: Color32::from_rgb(247, 247, 247),
            border: Color32::from_rgb(224, 224, 224),
            text_primary: Color32::from_rgb(26, 26, 26),
            text_secondary: Color32::from_rgb(97, 97, 97),
            accent: Color32::from_rgb(0, 103, 192), // #0067C0 Win11 Light Accent
            accent_text: Color32::WHITE,
            banner_bg: Color32::from_rgb(232, 243, 252),
            banner_border: Color32::from_rgb(166, 206, 238),
            warning_bg: Color32::from_rgb(255, 244, 206),
            warning_text: Color32::from_rgb(157, 93, 0),
            danger_bg: Color32::from_rgb(196, 43, 28),
            danger_text: Color32::from_rgb(196, 43, 28),
            success_text: Color32::from_rgb(15, 123, 15),
            chip_bg: Color32::from_rgb(236, 236, 236),
        }
    }
}

pub fn apply_fluent_theme(ctx: &egui::Context, dark: bool) -> FluentPalette {
    let palette = if dark {
        FluentPalette::dark()
    } else {
        FluentPalette::light()
    };

    let mut style = Style::default();
    let mut visuals = if dark {
        Visuals::dark()
    } else {
        Visuals::light()
    };

    visuals.panel_fill = palette.canvas;
    visuals.window_fill = palette.surface;
    visuals.extreme_bg_color = palette.surface_alt;
    visuals.faint_bg_color = palette.surface_alt;
    visuals.window_stroke = Stroke::new(1.0, palette.border);
    visuals.window_corner_radius = CornerRadius::same(8);
    visuals.menu_corner_radius = CornerRadius::same(6);
    visuals.selection.bg_fill = palette.accent;
    visuals.selection.stroke = Stroke::new(1.0, palette.accent_text);
    visuals.override_text_color = Some(palette.text_primary);

    visuals.widgets.noninteractive.bg_fill = palette.surface;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, palette.border);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(6);

    visuals.widgets.inactive.bg_fill = palette.surface_alt;
    visuals.widgets.inactive.weak_bg_fill = palette.surface_alt;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, palette.border);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(5);

    visuals.widgets.hovered.bg_fill = if dark {
        Color32::from_rgb(62, 62, 62)
    } else {
        Color32::from_rgb(235, 235, 235)
    };
    visuals.widgets.hovered.weak_bg_fill = visuals.widgets.hovered.bg_fill;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, palette.accent);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(5);

    visuals.widgets.active.bg_fill = palette.accent;
    visuals.widgets.active.weak_bg_fill = palette.accent;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0, palette.accent);
    visuals.widgets.active.corner_radius = CornerRadius::same(5);

    style.visuals = visuals;
    style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    style.spacing.text_edit_width = 260.0;

    let theme = if dark {
        egui::Theme::Dark
    } else {
        egui::Theme::Light
    };
    ctx.set_theme(theme);
    ctx.set_style_of(theme, style);
    palette
}
