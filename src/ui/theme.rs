use eframe::egui;

#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub bg_canvas: egui::Color32,
    pub bg_sidebar: egui::Color32,
    pub bg_card: egui::Color32,
    pub bg_card_alt: egui::Color32,
    pub bg_input: egui::Color32,
    pub border: egui::Color32,
    pub text_primary: egui::Color32,
    pub text_muted: egui::Color32,
    pub accent: egui::Color32,
    pub accent_soft: egui::Color32,
    pub success: egui::Color32,
    pub warning: egui::Color32,
    pub danger: egui::Color32,
    pub info: egui::Color32,
}

impl Palette {
    pub fn dark() -> Self {
        Self {
            bg_canvas: egui::Color32::from_rgb(11, 15, 23),
            bg_sidebar: egui::Color32::from_rgb(15, 20, 31),
            bg_card: egui::Color32::from_rgb(19, 25, 38),
            bg_card_alt: egui::Color32::from_rgb(24, 32, 48),
            bg_input: egui::Color32::from_rgb(13, 18, 28),
            border: egui::Color32::from_rgb(35, 46, 67),
            text_primary: egui::Color32::from_rgb(233, 240, 248),
            text_muted: egui::Color32::from_rgb(139, 154, 178),
            accent: egui::Color32::from_rgb(45, 212, 191),
            accent_soft: egui::Color32::from_rgba_unmultiplied(45, 212, 191, 28),
            success: egui::Color32::from_rgb(52, 211, 153),
            warning: egui::Color32::from_rgb(251, 191, 36),
            danger: egui::Color32::from_rgb(248, 113, 113),
            info: egui::Color32::from_rgb(96, 165, 250),
        }
    }

    pub fn light() -> Self {
        Self {
            bg_canvas: egui::Color32::from_rgb(244, 247, 251),
            bg_sidebar: egui::Color32::from_rgb(236, 241, 248),
            bg_card: egui::Color32::from_rgb(255, 255, 255),
            bg_card_alt: egui::Color32::from_rgb(248, 250, 253),
            bg_input: egui::Color32::from_rgb(255, 255, 255),
            border: egui::Color32::from_rgb(218, 226, 238),
            text_primary: egui::Color32::from_rgb(18, 24, 38),
            text_muted: egui::Color32::from_rgb(94, 108, 132),
            accent: egui::Color32::from_rgb(13, 148, 136),
            accent_soft: egui::Color32::from_rgba_unmultiplied(13, 148, 136, 26),
            success: egui::Color32::from_rgb(16, 158, 108),
            warning: egui::Color32::from_rgb(217, 119, 6),
            danger: egui::Color32::from_rgb(220, 38, 38),
            info: egui::Color32::from_rgb(37, 99, 235),
        }
    }
}

pub fn apply_theme(ctx: &egui::Context, dark: bool) -> Palette {
    let p = if dark {
        Palette::dark()
    } else {
        Palette::light()
    };

    let theme = if dark {
        egui::Theme::Dark
    } else {
        egui::Theme::Light
    };

    let mut visuals = if dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };

    visuals.panel_fill = p.bg_canvas;
    visuals.window_fill = p.bg_card;
    visuals.extreme_bg_color = p.bg_input;
    visuals.faint_bg_color = p.bg_card_alt;
    visuals.selection.bg_fill = p.accent_soft;
    visuals.selection.stroke = egui::Stroke::new(1.0, p.accent);
    visuals.hyperlink_color = p.accent;

    visuals.widgets.noninteractive.bg_fill = p.bg_card;
    visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0, p.border);
    visuals.widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0, p.text_primary);
    visuals.widgets.noninteractive.corner_radius = egui::CornerRadius::same(8);

    visuals.widgets.inactive.bg_fill = p.bg_card_alt;
    visuals.widgets.inactive.weak_bg_fill = p.bg_card_alt;
    visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, p.border);
    visuals.widgets.inactive.fg_stroke = egui::Stroke::new(1.0, p.text_primary);
    visuals.widgets.inactive.corner_radius = egui::CornerRadius::same(7);

    visuals.widgets.hovered.bg_fill = p.bg_card_alt;
    visuals.widgets.hovered.weak_bg_fill = p.bg_card_alt;
    visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.2, p.accent);
    visuals.widgets.hovered.fg_stroke = egui::Stroke::new(1.0, p.text_primary);
    visuals.widgets.hovered.corner_radius = egui::CornerRadius::same(7);

    visuals.widgets.active.bg_fill = p.accent_soft;
    visuals.widgets.active.weak_bg_fill = p.accent_soft;
    visuals.widgets.active.bg_stroke = egui::Stroke::new(1.5, p.accent);
    visuals.widgets.active.fg_stroke = egui::Stroke::new(1.0, p.text_primary);
    visuals.widgets.active.corner_radius = egui::CornerRadius::same(7);

    ctx.set_theme(theme);
    ctx.set_visuals_of(theme, visuals);

    ctx.style_mut_of(theme, |style| {
        style.spacing.item_spacing = egui::vec2(8.0, 7.0);
        style.spacing.button_padding = egui::vec2(10.0, 6.0);
        style.spacing.window_margin = egui::Margin::same(14);
        style.spacing.indent = 16.0;
    });

    p
}

pub fn card_frame(p: &Palette) -> egui::Frame {
    egui::Frame::new()
        .fill(p.bg_card)
        .stroke(egui::Stroke::new(1.0, p.border))
        .corner_radius(egui::CornerRadius::same(10))
        .inner_margin(egui::Margin::symmetric(14, 12))
}

pub fn subcard_frame(p: &Palette) -> egui::Frame {
    egui::Frame::new()
        .fill(p.bg_card_alt)
        .stroke(egui::Stroke::new(1.0, p.border))
        .corner_radius(egui::CornerRadius::same(8))
        .inner_margin(egui::Margin::symmetric(10, 8))
}

pub fn pill(ui: &mut egui::Ui, text: &str, color: egui::Color32) {
    let bg = egui::Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 30);
    let border = egui::Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 90);
    egui::Frame::new()
        .fill(bg)
        .stroke(egui::Stroke::new(1.0, border))
        .corner_radius(egui::CornerRadius::same(99))
        .inner_margin(egui::Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).color(color).size(11.0).strong());
        });
}

pub fn section_header(ui: &mut egui::Ui, p: &Palette, title: &str, subtitle: &str) {
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(
                egui::RichText::new(title)
                    .size(21.0)
                    .color(p.text_primary)
                    .strong(),
            );
            if !subtitle.is_empty() {
                ui.label(
                    egui::RichText::new(subtitle)
                        .size(12.5)
                        .color(p.text_muted),
                );
            }
        });
    });
    ui.add_space(6.0);
}

pub fn accent_button(text: &str, p: &Palette) -> egui::Button<'static> {
    egui::Button::new(
        egui::RichText::new(text.to_string())
            .color(egui::Color32::from_rgb(9, 15, 22))
            .strong(),
    )
    .fill(p.accent)
    .stroke(egui::Stroke::new(1.0, p.accent))
    .corner_radius(egui::CornerRadius::same(7))
}

pub fn danger_button(text: &str, p: &Palette) -> egui::Button<'static> {
    let bg = egui::Color32::from_rgba_unmultiplied(p.danger.r(), p.danger.g(), p.danger.b(), 32);
    egui::Button::new(egui::RichText::new(text.to_string()).color(p.danger).strong())
        .fill(bg)
        .stroke(egui::Stroke::new(1.0, p.danger))
        .corner_radius(egui::CornerRadius::same(7))
}
