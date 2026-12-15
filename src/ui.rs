//! Interface graphique RDX (eframe / egui + OpenGL) :
//!   - Lanceur sobre & ergonomique (onglets Contrôler / Ce poste, QR Code 2FA, Options avancées)
//!   - Session plein écran type RDP Windows (Maximize -> Fullscreen automatique, barre supérieure
//!     auto-masquée au survol du bord haut avec sélection d'écran, ratio, 16/32 bits, réduire, fenêtrer, quitter)
//!   - Compatibilité toutes résolutions, tous ratios et orientations (paysage, portrait, bureau étendu)
use crate::{
    capture::list_monitors,
    config::{self, Conf},
    host::{self, HostHandle},
    icon,
    net::DEFAULT_SIGNAL,
    proto::*,
    tray::{self, TrayGuard},
    viewer::{self, ActiveSession},
};
use eframe::egui::{self, Color32, FontData, FontDefinitions, FontFamily, Pos2, Rect, RichText, Rounding, Sense, Stroke, TextureHandle, TextureOptions, Vec2};
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// Palette sobre "Studio Instrument"
const BG_CANVAS: Color32 = Color32::from_rgb(13, 16, 21);
const BG_SURFACE: Color32 = Color32::from_rgb(21, 26, 35);
const BG_INPUT: Color32 = Color32::from_rgb(15, 19, 27);
const BG_HOVER: Color32 = Color32::from_rgb(30, 38, 52);
const BORDER: Color32 = Color32::from_rgb(39, 49, 64);
const TEXT_MAIN: Color32 = Color32::from_rgb(236, 241, 248);
const TEXT_MUTED: Color32 = Color32::from_rgb(138, 151, 168);
const ACCENT: Color32 = Color32::from_rgb(59, 130, 246);
const OK_GREEN: Color32 = Color32::from_rgb(34, 197, 94);
const WARN_AMBER: Color32 = Color32::from_rgb(245, 158, 11);
const ERR_RED: Color32 = Color32::from_rgb(239, 68, 68);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Control,
    Host,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScaleMode {
    Fit,
    Native1To1,
    Fill,
}

impl ScaleMode {
    fn label(self) -> &'static str {
        match self {
            ScaleMode::Fit => "Ajuster",
            ScaleMode::Native1To1 => "1:1",
            ScaleMode::Fill => "Remplir",
        }
    }
    fn next(self) -> Self {
        match self {
            ScaleMode::Fit => ScaleMode::Native1To1,
            ScaleMode::Native1To1 => ScaleMode::Fill,
            ScaleMode::Fill => ScaleMode::Fit,
        }
    }
}

enum ConnectJob {
    Running(String),
    Ready(ActiveSession),
    Failed(String),
}

pub struct RdxApp {
    conf: Conf,
    my_key: String,
    tab: Tab,

    // Onglet Contrôler (Viewer)
    remote_key_input: String,
    totp_input: String,
    start_fullscreen: bool,
    color_bits: u8,
    scale_mode: ScaleMode,
    signal_input: String,
    show_adv_viewer: bool,
    connect_job: Option<Arc<Mutex<ConnectJob>>>,
    viewer_error: Option<String>,

    // Onglet Ce poste (Host)
    authorized_viewer_input: String,
    default_monitor: u8,
    local_monitors: Vec<MonitorDesc>,
    autostart: bool,
    show_adv_host: bool,
    confirm_regen_id: bool,
    host_handle: Option<HostHandle>,
    host_error: Option<String>,
    qr_tex: Option<(String, TextureHandle)>,
    show_qr: bool,
    copied_until: Option<(Instant, &'static str)>,

    // Session active (Viewer connecté)
    session: Option<ActiveSession>,
    remote_tex: Option<TextureHandle>,
    uploaded_gen: u64,
    tex_is_nearest: bool,
    is_fullscreen: bool,
    suppress_max_to_fs_until: Instant,
    bar_pinned: bool,
    bar_reveal_until: Instant,
    capture_sys_keys: bool,
    show_remote_cursor: bool,
    last_sent_mouse: (u16, u16),
    pan_norm: Vec2,

    // Icône & Tray
    logo_tex: Option<TextureHandle>,
    hwnd_registered: bool,
    start_hidden_in_tray: bool,
    _tray: TrayGuard,
}

pub fn launch_gui(start_in_tray: bool, auto_host: bool) -> anyhow::Result<()> {
    let (_, _, my_key) = config::ensure_identity()?;
    let conf = config::load();
    let tray_guard = tray::spawn_tray();

    let viewport = egui::ViewportBuilder::default()
        .with_title("RDX")
        .with_inner_size([540.0, 620.0])
        .with_min_inner_size([460.0, 500.0])
        .with_icon(Arc::new(icon::window_icon()));

    let opts = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "RDX",
        opts,
        Box::new(move |cc| {
            setup_fonts_and_theme(&cc.egui_ctx);
            let mut app = RdxApp::new(conf, my_key, tray_guard, start_in_tray, auto_host);
            if auto_host || start_in_tray {
                app.tab = Tab::Host;
                app.try_start_host();
            }
            Ok(Box::new(app))
        }),
    )
    .map_err(|e| anyhow::anyhow!("Erreur interface graphique : {e}"))
}

fn setup_fonts_and_theme(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    if let Ok(segoe) = std::fs::read(r"C:\Windows\Fonts\segoeui.ttf") {
        fonts.font_data.insert("segoe".into(), Arc::new(FontData::from_owned(segoe)));
        fonts.families.entry(FontFamily::Proportional).or_default().insert(0, "segoe".into());
    }
    for mono_path in [r"C:\Windows\Fonts\CascadiaMono.ttf", r"C:\Windows\Fonts\consola.ttf"] {
        if let Ok(mono) = std::fs::read(mono_path) {
            fonts.font_data.insert("win_mono".into(), Arc::new(FontData::from_owned(mono)));
            fonts.families.entry(FontFamily::Monospace).or_default().insert(0, "win_mono".into());
            break;
        }
    }
    ctx.set_fonts(fonts);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = Vec2::new(8.0, 8.0);
    style.spacing.button_padding = Vec2::new(12.0, 7.0);
    style.spacing.window_margin = egui::Margin::same(18.0);
    style.visuals = egui::Visuals::dark();
    style.visuals.panel_fill = BG_CANVAS;
    style.visuals.window_fill = BG_SURFACE;
    style.visuals.extreme_bg_color = BG_INPUT;
    style.visuals.faint_bg_color = BG_SURFACE;
    style.visuals.override_text_color = Some(TEXT_MAIN);
    style.visuals.selection.bg_fill = ACCENT;
    style.visuals.selection.stroke = Stroke::new(1.0_f32, Color32::WHITE);

    let r = Rounding::same(7.0);
    style.visuals.widgets.noninteractive.bg_fill = BG_SURFACE;
    style.visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    style.visuals.widgets.noninteractive.rounding = r;

    style.visuals.widgets.inactive.bg_fill = BG_SURFACE;
    style.visuals.widgets.inactive.weak_bg_fill = BG_SURFACE;
    style.visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    style.visuals.widgets.inactive.rounding = r;

    style.visuals.widgets.hovered.bg_fill = BG_HOVER;
    style.visuals.widgets.hovered.weak_bg_fill = BG_HOVER;
    style.visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(66, 82, 108));
    style.visuals.widgets.hovered.rounding = r;

    style.visuals.widgets.active.bg_fill = ACCENT;
    style.visuals.widgets.active.weak_bg_fill = ACCENT;
    style.visuals.widgets.active.rounding = r;
    ctx.set_style(style);
}

impl RdxApp {
    fn new(conf: Conf, my_key: String, tray_guard: TrayGuard, start_in_tray: bool, _auto_host: bool) -> Self {
        let remote_key = conf.get("host_key").cloned().unwrap_or_default();
        let viewer_key = conf.get("viewer_key").cloned().unwrap_or_default();
        let signal = config::signal_server(&conf);
        let color_bits = conf
            .get("color_bits")
            .and_then(|s| s.parse().ok())
            .filter(|&b| b == 16 || b == 32)
            .unwrap_or(32);
        let default_mon = conf.get("default_monitor").and_then(|s| s.parse().ok()).unwrap_or(0);
        let start_fs = conf.get("start_fullscreen").map(|v| v != "0").unwrap_or(true);
        let local_monitors = list_monitors().unwrap_or_default();
        let default_tab = if remote_key.is_empty() && !viewer_key.is_empty() {
            Tab::Host
        } else {
            Tab::Control
        };

        Self {
            conf,
            my_key,
            tab: default_tab,
            remote_key_input: remote_key,
            totp_input: String::new(),
            start_fullscreen: start_fs,
            color_bits,
            scale_mode: ScaleMode::Fit,
            signal_input: signal,
            show_adv_viewer: false,
            connect_job: None,
            viewer_error: None,

            authorized_viewer_input: viewer_key,
            default_monitor: default_mon,
            local_monitors,
            autostart: config::is_autostart_enabled(),
            show_adv_host: false,
            confirm_regen_id: false,
            host_handle: None,
            host_error: None,
            qr_tex: None,
            show_qr: false,
            copied_until: None,

            session: None,
            remote_tex: None,
            uploaded_gen: 0,
            tex_is_nearest: false,
            is_fullscreen: false,
            suppress_max_to_fs_until: Instant::now(),
            bar_pinned: false,
            bar_reveal_until: Instant::now(),
            capture_sys_keys: true,
            show_remote_cursor: true,
            last_sent_mouse: (u16::MAX, u16::MAX),
            pan_norm: Vec2::splat(0.5),

            logo_tex: None,
            hwnd_registered: false,
            start_hidden_in_tray: start_in_tray,
            _tray: tray_guard,
        }
    }

    fn persist_conf(&mut self) {
        self.conf.insert("host_key".into(), self.remote_key_input.trim().into());
        self.conf.insert("viewer_key".into(), self.authorized_viewer_input.trim().into());
        self.conf.insert("signal_server".into(), self.signal_input.trim().into());
        self.conf.insert("color_bits".into(), self.color_bits.to_string());
        self.conf.insert("default_monitor".into(), self.default_monitor.to_string());
        self.conf.insert("start_fullscreen".into(), if self.start_fullscreen { "1" } else { "0" }.into());
        let _ = config::save(&self.conf);
    }

    fn try_start_host(&mut self) {
        self.persist_conf();
        self.host_error = None;
        if let Some(h) = self.host_handle.take() {
            h.stop();
        }
        match host::spawn_background(self.default_monitor) {
            Ok(h) => self.host_handle = Some(h),
            Err(e) => self.host_error = Some(format!("{e:#}")),
        }
    }

    fn start_connect(&mut self, ctx: &egui::Context) {
        if self.connect_job.is_some() {
            return;
        }
        self.persist_conf();
        self.viewer_error = None;
        let signal = if self.signal_input.trim().is_empty() {
            DEFAULT_SIGNAL.to_string()
        } else {
            self.signal_input.trim().to_string()
        };
        let host_key = self.remote_key_input.trim().to_string();
        let totp = self.totp_input.trim().to_string();
        let bits = self.color_bits;
        let job = Arc::new(Mutex::new(ConnectJob::Running("Initialisation…".into())));
        let job_w = job.clone();
        let ctx_w = ctx.clone();

        std::thread::spawn(move || {
            let res = viewer::connect_session(&signal, &host_key, &totp, bits, ctx_w.clone(), |st| {
                if let Ok(mut g) = job_w.lock() {
                    if matches!(*g, ConnectJob::Running(_)) {
                        *g = ConnectJob::Running(st.to_string());
                    }
                }
                ctx_w.request_repaint();
            });
            if let Ok(mut g) = job_w.lock() {
                *g = match res {
                    Ok(sess) => ConnectJob::Ready(sess),
                    Err(e) => ConnectJob::Failed(format!("{e:#}")),
                };
            }
            ctx_w.request_repaint();
        });
        self.connect_job = Some(job);
    }

    fn enter_session(&mut self, ctx: &egui::Context, sess: ActiveSession) {
        let tx = sess.sender.tx_ctrl.clone();
        viewer::set_keyboard_capture(self.capture_sys_keys, Some(tx));
        self.totp_input.clear(); // ne garde jamais le code 2FA en mémoire
        self.remote_tex = None;
        self.uploaded_gen = 0;
        self.bar_reveal_until = Instant::now() + Duration::from_millis(2400);
        self.session = Some(sess);

        if self.start_fullscreen {
            self.set_fullscreen_mode(ctx, true);
        } else {
            self.suppress_max_to_fs_until = Instant::now() + Duration::from_millis(400);
            ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(Vec2::new(1280.0, 760.0)));
        }
    }

    fn leave_session(&mut self, ctx: &egui::Context) {
        viewer::set_keyboard_capture(false, None);
        self.session = None;
        self.remote_tex = None;
        if self.is_fullscreen {
            self.set_fullscreen_mode(ctx, false);
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(Vec2::new(540.0, 620.0)));
    }

    fn set_fullscreen_mode(&mut self, ctx: &egui::Context, enable: bool) {
        self.is_fullscreen = enable;
        self.suppress_max_to_fs_until = Instant::now() + Duration::from_millis(450);
        if enable {
            ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(true));
            self.bar_reveal_until = Instant::now() + Duration::from_millis(1800);
        } else {
            ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(false));
        }
    }

    fn ensure_qr_texture(&mut self, ctx: &egui::Context, uri: &str) -> Option<TextureHandle> {
        if let Some((ref cached_uri, ref tex)) = self.qr_tex {
            if cached_uri == uri {
                return Some(tex.clone());
            }
        }
        let code = qrcode::QrCode::new(uri.as_bytes()).ok()?;
        let width = code.width();
        let pad = 3usize;
        let side = width + pad * 2;
        let mut pixels = vec![Color32::WHITE; side * side];
        for y in 0..width {
            for x in 0..width {
                if code[(x, y)] == qrcode::Color::Dark {
                    pixels[(y + pad) * side + (x + pad)] = Color32::from_rgb(12, 15, 20);
                }
            }
        }
        let img = egui::ColorImage {
            size: [side, side],
            pixels,
        };
        let tex = ctx.load_texture("totp_qr", img, TextureOptions::NEAREST);
        self.qr_tex = Some((uri.to_string(), tex.clone()));
        Some(tex)
    }

    fn mark_copied(&mut self, tag: &'static str) {
        self.copied_until = Some((Instant::now() + Duration::from_millis(1800), tag));
    }

    fn is_copied(&self, tag: &'static str) -> bool {
        self.copied_until
            .map(|(until, t)| t == tag && Instant::now() < until)
            .unwrap_or(false)
    }
}

impl eframe::App for RdxApp {
    fn update(&mut self, ctx: &egui::Context, frame: &mut eframe::Frame) {
        // Enregistre le HWND principal une seule fois pour le hook clavier Win32 et le System Tray
        if !self.hwnd_registered {
            if let Ok(wh) = frame.window_handle() {
                if let RawWindowHandle::Win32(h) = wh.as_raw() {
                    let hwnd = h.hwnd.get();
                    tray::register_main_hwnd(hwnd);
                    viewer::ensure_keyboard_hook(hwnd);
                    self.hwnd_registered = true;
                    if self.start_hidden_in_tray {
                        self.start_hidden_in_tray = false;
                        tray::hide_main_window();
                    }
                }
            }
        }

        if tray::take_quit_request() {
            if let Some(h) = self.host_handle.take() {
                h.stop();
            }
            self.session = None;
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        if tray::take_restore_request() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }

        // Si le partage Host est actif et que l'utilisateur clique sur X du lanceur, on réduit en Tray
        if self.session.is_none()
            && self.host_handle.is_some()
            && ctx.input(|i| i.viewport().close_requested())
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            tray::hide_main_window();
        }

        // Vérifie l'avancement d'une connexion Viewer en arrière-plan
        let mut ready_session = None;
        let mut clear_job = false;
        if let Some(ref job) = self.connect_job {
            if let Ok(mut g) = job.lock() {
                match std::mem::replace(&mut *g, ConnectJob::Running(String::new())) {
                    ConnectJob::Running(s) => *g = ConnectJob::Running(s),
                    ConnectJob::Ready(sess) => {
                        ready_session = Some(sess);
                        clear_job = true;
                    }
                    ConnectJob::Failed(err) => {
                        self.viewer_error = Some(err);
                        clear_job = true;
                    }
                }
            }
        }
        if clear_job {
            self.connect_job = None;
        }
        if let Some(sess) = ready_session {
            self.enter_session(ctx, sess);
        }

        if self.session.is_some() {
            self.render_active_session(ctx);
        } else {
            self.render_launcher(ctx);
        }
    }
}

// ======================= MODE SESSION ACTIVE (PLEIN ÉCRAN RDP) =======================

impl RdxApp {
    fn render_active_session(&mut self, ctx: &egui::Context) {
        // 1. Si la liaison P2P s'est fermée côté distant, retour propre au lanceur
        let connected = self
            .session
            .as_ref()
            .map(|s| s.sender.telemetry.connected.load(Ordering::Relaxed))
            .unwrap_or(false);
        if !connected {
            self.viewer_error = Some("La session distante s'est terminée.".into());
            self.leave_session(ctx);
            return;
        }

        // 2. Comportement RDP : dès que la fenêtre est Maximisée (bouton □ ou Win+Haut), bascule en Plein écran !
        if Instant::now() >= self.suppress_max_to_fs_until {
            let is_max = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
            if is_max && !self.is_fullscreen {
                self.set_fullscreen_mode(ctx, true);
            }
        }
        if viewer::take_fullscreen_hotkey() {
            let target = !self.is_fullscreen;
            self.set_fullscreen_mode(ctx, target);
        }

        // 3. Synchronisation de la texture GPU OpenGL avec la dernière image décodée
        let (mut fw, mut fh, mut remote_cursor, mut cur_mon_sel, mut cur_bits) = (0usize, 0usize, (u16::MAX, u16::MAX), 0u8, self.color_bits);
        let mut need_upload: Option<(usize, usize, Vec<u8>, u64)> = None;
        if let Some(ref sess) = self.session {
            let fg = sess.frame.lock().unwrap();
            fw = fg.w;
            fh = fg.h;
            remote_cursor = fg.cursor;
            cur_mon_sel = fg.mon_sel;
            if fg.color_bits == 16 || fg.color_bits == 32 {
                cur_bits = fg.color_bits;
            }
            if fg.generation != self.uploaded_gen && fg.w > 0 && fg.h > 0 {
                need_upload = Some((fg.w, fg.h, fg.rgba.clone(), fg.generation));
            }
        }

        let screen_rect = ctx.screen_rect();
        let exact_1to1 = self.scale_mode == ScaleMode::Native1To1
            || (fw == screen_rect.width() as usize && fh == screen_rect.height() as usize);
        let tex_opts = if exact_1to1 {
            TextureOptions::NEAREST
        } else {
            TextureOptions::LINEAR
        };

        if let Some((w, h, rgba, gen_id)) = need_upload {
            let img = egui::ColorImage::from_rgba_unmultiplied([w, h], &rgba);
            match &mut self.remote_tex {
                Some(tex) => tex.set(img, tex_opts),
                None => {
                    self.remote_tex = Some(ctx.load_texture("remote_desktop", img, tex_opts));
                }
            }
            self.tex_is_nearest = exact_1to1;
            self.uploaded_gen = gen_id;
        } else if let Some(ref mut tex) = self.remote_tex {
            if self.tex_is_nearest != exact_1to1 {
                self.tex_is_nearest = exact_1to1;
                // Le filtrage s'ajustera à la prochaine trame
                let _ = tex;
            }
        }

        // 4. Détection du survol du bord supérieur de l'écran (barre auto-masquée façon RDP)
        let pointer_pos = ctx.input(|i| i.pointer.hover_pos().or_else(|| i.pointer.latest_pos()));
        if let Some(pos) = pointer_pos {
            if pos.y <= 6.0 {
                self.bar_reveal_until = Instant::now() + Duration::from_millis(1200);
            }
        }

        let bar_w = (screen_rect.width() - 32.0).clamp(420.0, 820.0);
        let bar_h = 38.0;
        let bar_x = screen_rect.center().x - bar_w * 0.5;
        let active_bar_zone = Rect::from_min_size(Pos2::new(bar_x - 12.0, 0.0), Vec2::new(bar_w + 24.0, bar_h + 12.0));
        let hovering_bar = pointer_pos.map(|p| active_bar_zone.contains(p)).unwrap_or(false);
        let popup_open = ctx.memory(|m| m.any_popup_open());
        if hovering_bar || popup_open {
            self.bar_reveal_until = Instant::now() + Duration::from_millis(750);
        }

        let bar_visible = self.bar_pinned || Instant::now() < self.bar_reveal_until;
        let anim_t = ctx.animate_bool_with_time(egui::Id::new("rdp_topbar_anim"), bar_visible, 0.14);

        // 5. Rendu plein cadre du bureau distant (tous formats, ratios et orientations)
        let panel_frame = egui::Frame::none().fill(Color32::BLACK);
        egui::CentralPanel::default().frame(panel_frame).show(ctx, |ui| {
            let avail = ui.max_rect();
            let (resp, painter) = ui.allocate_painter(avail.size(), Sense::click_and_drag());

            if let Some(ref tex) = self.remote_tex {
                if fw > 0 && fh > 0 {
                    let (draw_rect, uv_rect) = compute_viewport_mapping(
                        avail,
                        Vec2::new(fw as f32, fh as f32),
                        self.scale_mode,
                        pointer_pos,
                        &mut self.pan_norm,
                    );
                    painter.image(tex.id(), draw_rect, uv_rect, Color32::WHITE);

                    // Curseur distant discret synchronisé
                    if self.show_remote_cursor && remote_cursor.0 != u16::MAX {
                        let rx = remote_cursor.0 as f32 / 65535.0;
                        let ry = remote_cursor.1 as f32 / 65535.0;
                        if rx >= uv_rect.min.x && rx <= uv_rect.max.x && ry >= uv_rect.min.y && ry <= uv_rect.max.y {
                            let ux = (rx - uv_rect.min.x) / (uv_rect.width().max(1e-5));
                            let uy = (ry - uv_rect.min.y) / (uv_rect.height().max(1e-5));
                            let cp = Pos2::new(
                                draw_rect.left() + ux * draw_rect.width(),
                                draw_rect.top() + uy * draw_rect.height(),
                            );
                            painter.circle_filled(cp, 3.5, Color32::from_rgba_unmultiplied(255, 255, 255, 190));
                            painter.circle_stroke(cp, 4.0, Stroke::new(1.2_f32, Color32::from_rgba_unmultiplied(15, 20, 30, 220)));
                        }
                    }

                    // Transmission souris au poste distant (uniquement si le curseur n'est PAS sur la barre supérieure)
                    let block_mouse = (bar_visible && hovering_bar) || popup_open;
                    if !block_mouse {
                        if let Some(ref sess) = self.session {
                            forward_mouse_events(ctx, &resp, draw_rect, uv_rect, &sess.sender, &mut self.last_sent_mouse);
                        }
                    }
                }
            } else {
                painter.text(
                    avail.center(),
                    egui::Align2::CENTER_CENTER,
                    "Connexion établie — réception du premier affichage…",
                    egui::FontId::proportional(15.0),
                    TEXT_MUTED,
                );
            }
        });

        // 6. Languette ultra-fine au sommet quand la barre est repliée (repère visuel discret)
        if anim_t < 0.05 {
            let hint_rect = Rect::from_center_size(Pos2::new(screen_rect.center().x, 1.5), Vec2::new(88.0, 3.0));
            ctx.layer_painter(egui::LayerId::new(egui::Order::Foreground, egui::Id::new("top_hint")))
                .rect_filled(hint_rect, Rounding::same(2.0), Color32::from_rgba_unmultiplied(96, 165, 250, 115));
        }

        // 7. Barre flottante auto-masquée en haut de l'écran (façon RDP Windows)
        if anim_t > 0.01 {
            let y_off = -bar_h * (1.0 - anim_t);
            let mut want_disconnect = false;
            let mut toggle_fs = false;
            let mut want_minimize = false;

            egui::Area::new(egui::Id::new("rdx_rdp_topbar"))
                .order(egui::Order::Foreground)
                .fixed_pos(Pos2::new(bar_x, y_off))
                .show(ctx, |ui| {
                    let bar_frame = egui::Frame::none()
                        .fill(Color32::from_rgba_unmultiplied(18, 23, 32, 244))
                        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(45, 57, 76)))
                        .rounding(Rounding {
                            nw: 0.0,
                            ne: 0.0,
                            sw: 11.0,
                            se: 11.0,
                        })
                        .inner_margin(egui::Margin::symmetric(12.0, 6.0));

                    bar_frame.show(ui, |ui| {
                        ui.set_width(bar_w - 24.0);
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;

                            // Logo SVG + Statut temps réel
                            let logo = self.logo_tex.get_or_insert_with(|| {
                                ctx.load_texture("rdx_logo", icon::color_image(48), TextureOptions::LINEAR)
                            });
                            ui.add(egui::Image::new((logo.id(), Vec2::splat(18.0))));

                            if let Some(ref sess) = self.session {
                                let tel = &sess.sender.telemetry;
                                let is_relay = tel.is_relay.load(Ordering::Relaxed);
                                let rtt = tel.rtt_ms.load(Ordering::Relaxed);
                                let fps = sess.fps.load(Ordering::Relaxed);
                                let mbps = tel.rx_kbps.load(Ordering::Relaxed) as f32 / 1000.0;

                                let (dot_col, mode_txt) = if is_relay {
                                    (WARN_AMBER, "Relais")
                                } else {
                                    (OK_GREEN, "P2P")
                                };
                                let (dot_r, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
                                ui.painter().circle_filled(dot_r.center(), 3.5, dot_col);
                                ui.label(
                                    RichText::new(format!("{mode_txt} · {rtt} ms · {fps} fps · {mbps:.1} Mb/s"))
                                        .size(12.0)
                                        .color(TEXT_MUTED),
                                );
                            }

                            ui.separator();

                            // Sélecteur d'écran distant à la volée
                            if let Some(ref sess) = self.session {
                                let mons = sess.monitors.lock().unwrap().clone();
                                if !mons.is_empty() {
                                    for m in &mons {
                                        let active = cur_mon_sel == m.id;
                                        let btn = egui::Button::new(
                                            RichText::new(format!("{}", m.id + 1))
                                                .size(12.0)
                                                .strong(),
                                        )
                                        .selected(active)
                                        .min_size(Vec2::new(24.0, 22.0));
                                        if ui.add(btn).on_hover_text(m.detail_label()).clicked() {
                                            let _ = sess.sender.send_ctrl(vec![SELECT_MONITOR, m.id]);
                                        }
                                    }
                                    if mons.len() > 1 {
                                        let active_all = cur_mon_sel == MON_ALL;
                                        let btn = egui::Button::new(RichText::new("Tous").size(12.0))
                                            .selected(active_all)
                                            .min_size(Vec2::new(40.0, 22.0));
                                        if ui
                                            .add(btn)
                                            .on_hover_text("Afficher tous les écrans distants simultanément")
                                            .clicked()
                                        {
                                            let _ = sess.sender.send_ctrl(vec![SELECT_MONITOR, MON_ALL]);
                                        }
                                    }
                                    ui.separator();
                                }
                            }

                            // Mode d'échelle / ratio
                            if ui
                                .button(RichText::new(self.scale_mode.label()).size(12.0))
                                .on_hover_text("Basculer le mode d'adaptation d'écran (Ajuster le ratio / Pixel 1:1 / Remplir)")
                                .clicked()
                            {
                                self.scale_mode = self.scale_mode.next();
                            }

                            // Fidélité couleur 32-bit vs 16-bit
                            let bits_lbl = format!("{cur_bits}-bit");
                            if ui
                                .button(RichText::new(bits_lbl).size(12.0))
                                .on_hover_text("Basculer entre 32-bit (sans perte exacte) et 16-bit (haute réactivité)")
                                .clicked()
                            {
                                self.color_bits = if cur_bits == 32 { 16 } else { 32 };
                                if let Some(ref sess) = self.session {
                                    let _ = sess.sender.send_ctrl(vec![SET_QUALITY, self.color_bits, 60]);
                                }
                            }

                            // Menu raccourcis système & options rapides
                            ui.menu_button(RichText::new("Clavier ▾").size(12.0), |ui| {
                                ui.set_min_width(220.0);
                                if ui
                                    .checkbox(&mut self.capture_sys_keys, "Capturer touche Win & Alt+Tab")
                                    .changed()
                                {
                                    let tx = self.session.as_ref().map(|s| s.sender.tx_ctrl.clone());
                                    viewer::set_keyboard_capture(self.capture_sys_keys, tx);
                                }
                                ui.checkbox(&mut self.show_remote_cursor, "Afficher le repère curseur distant");
                                ui.separator();
                                if ui.button("Envoyer touche Windows").clicked() {
                                    if let Some(ref sess) = self.session {
                                        viewer::send_shortcut(&sess.sender, &[(0x5B, true)]);
                                    }
                                    ui.close_menu();
                                }
                                if ui.button("Afficher le bureau distant (Win+D)").clicked() {
                                    if let Some(ref sess) = self.session {
                                        viewer::send_shortcut(&sess.sender, &[(0x5B, true), (0x20, false)]);
                                    }
                                    ui.close_menu();
                                }
                            });

                            // Contrôles de fenêtre alignés à droite (Épingler, Réduire, Fenêtrer, Déconnecter)
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.spacing_mut().item_spacing.x = 4.0;

                                let close_btn = egui::Button::new(RichText::new("✕").size(13.0).color(TEXT_MAIN))
                                    .fill(Color32::from_rgb(153, 38, 38))
                                    .min_size(Vec2::new(28.0, 22.0));
                                if ui.add(close_btn).on_hover_text("Déconnecter la session").clicked() {
                                    want_disconnect = true;
                                }

                                let fs_icon = if self.is_fullscreen { "❐" } else { "⛶" };
                                let fs_tip = if self.is_fullscreen {
                                    "Mode fenêtré (Ctrl+Alt+Pause / Ctrl+Alt+F11)"
                                } else {
                                    "Plein écran (Ctrl+Alt+Pause / Ctrl+Alt+F11)"
                                };
                                if ui
                                    .add(egui::Button::new(RichText::new(fs_icon).size(13.0)).min_size(Vec2::new(28.0, 22.0)))
                                    .on_hover_text(fs_tip)
                                    .clicked()
                                {
                                    toggle_fs = true;
                                }

                                if ui
                                    .add(egui::Button::new(RichText::new("—").size(13.0)).min_size(Vec2::new(28.0, 22.0)))
                                    .on_hover_text("Réduire la fenêtre")
                                    .clicked()
                                {
                                    want_minimize = true;
                                }

                                let pin_lbl = if self.bar_pinned { "Épinglée" } else { "Auto" };
                                if ui
                                    .add(
                                        egui::Button::new(RichText::new(pin_lbl).size(11.5))
                                            .selected(self.bar_pinned)
                                            .min_size(Vec2::new(52.0, 22.0)),
                                    )
                                    .on_hover_text("Garder cette barre affichée ou la masquer automatiquement")
                                    .clicked()
                                {
                                    self.bar_pinned = !self.bar_pinned;
                                }
                            });
                        });
                    });
                });

            if want_minimize {
                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
            }
            if toggle_fs {
                let next = !self.is_fullscreen;
                self.set_fullscreen_mode(ctx, next);
            }
            if want_disconnect {
                self.leave_session(ctx);
            }
        }
    }
}

/// Calcule le rectangle d'affichage et les coordonnées UV pour s'adapter proprement à tout format,
/// résolution ou orientation d'écran (paysage, portrait 9:16, ultrawide 21:9, 4K, etc.).
fn compute_viewport_mapping(
    avail: Rect,
    remote: Vec2,
    mode: ScaleMode,
    pointer: Option<Pos2>,
    pan_norm: &mut Vec2,
) -> (Rect, Rect) {
    let unit_uv = Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0));
    if avail.width() <= 1.0 || avail.height() <= 1.0 || remote.x <= 1.0 || remote.y <= 1.0 {
        return (avail, unit_uv);
    }
    match mode {
        ScaleMode::Fill => (avail, unit_uv),
        ScaleMode::Fit => {
            let scale = (avail.width() / remote.x).min(avail.height() / remote.y);
            let size = Vec2::new((remote.x * scale).round(), (remote.y * scale).round());
            (Rect::from_center_size(avail.center(), size), unit_uv)
        }
        ScaleMode::Native1To1 => {
            if let Some(p) = pointer {
                if avail.contains(p) {
                    pan_norm.x = ((p.x - avail.left()) / avail.width()).clamp(0.0, 1.0);
                    pan_norm.y = ((p.y - avail.top()) / avail.height()).clamp(0.0, 1.0);
                }
            }
            let draw_w = remote.x.min(avail.width());
            let draw_h = remote.y.min(avail.height());
            let draw_rect = Rect::from_center_size(avail.center(), Vec2::new(draw_w, draw_h));

            let uv_w = (avail.width() / remote.x).min(1.0);
            let uv_h = (avail.height() / remote.y).min(1.0);
            let u0 = (1.0 - uv_w) * pan_norm.x;
            let v0 = (1.0 - uv_h) * pan_norm.y;
            let uv = Rect::from_min_size(Pos2::new(u0, v0), Vec2::new(uv_w, uv_h));
            (draw_rect, uv)
        }
    }
}

fn forward_mouse_events(
    ctx: &egui::Context,
    resp: &egui::Response,
    draw_rect: Rect,
    uv_rect: Rect,
    sender: &crate::net::P2pSender,
    last_sent: &mut (u16, u16),
) {
    if let Some(pos) = resp.hover_pos().or_else(|| ctx.input(|i| i.pointer.interact_pos())) {
        if draw_rect.width() > 1.0 && draw_rect.height() > 1.0 {
            let lx = ((pos.x - draw_rect.left()) / draw_rect.width()).clamp(0.0, 1.0);
            let ly = ((pos.y - draw_rect.top()) / draw_rect.height()).clamp(0.0, 1.0);
            let gx = (uv_rect.min.x + lx * uv_rect.width()).clamp(0.0, 1.0);
            let gy = (uv_rect.min.y + ly * uv_rect.height()).clamp(0.0, 1.0);
            let nx = (gx * 65535.0).round() as u16;
            let ny = (gy * 65535.0).round() as u16;
            if (nx, ny) != *last_sent {
                *last_sent = (nx, ny);
                let mut m = Vec::with_capacity(5);
                m.push(MOUSE_MOVE);
                m.extend_from_slice(&nx.to_le_bytes());
                m.extend_from_slice(&ny.to_le_bytes());
                let _ = sender.send_ctrl(m);
            }
        }
    }

    ctx.input(|i| {
        for ev in &i.events {
            match ev {
                egui::Event::PointerButton { button, pressed, .. } => {
                    let b = match button {
                        egui::PointerButton::Primary => 0,
                        egui::PointerButton::Secondary => 1,
                        egui::PointerButton::Middle => 2,
                        egui::PointerButton::Extra1 => 3,
                        egui::PointerButton::Extra2 => 4,
                    };
                    let _ = sender.send_ctrl(vec![MOUSE_BTN, b, *pressed as u8]);
                }
                egui::Event::MouseWheel { unit, delta, .. } => {
                    let mult = match unit {
                        egui::MouseWheelUnit::Line => 120.0,
                        egui::MouseWheelUnit::Page => 360.0,
                        egui::MouseWheelUnit::Point => 3.0,
                    };
                    let dx = (delta.x * mult).clamp(-32000.0, 32000.0) as i16;
                    let dy = (delta.y * mult).clamp(-32000.0, 32000.0) as i16;
                    if dx != 0 || dy != 0 {
                        let mut m = Vec::with_capacity(5);
                        m.push(WHEEL);
                        m.extend_from_slice(&dx.to_le_bytes());
                        m.extend_from_slice(&dy.to_le_bytes());
                        let _ = sender.send_ctrl(m);
                    }
                }
                _ => {}
            }
        }
    });
}

// ======================= MODE LANCEUR (SOBRE & ERGONOMIQUE) =======================

impl RdxApp {
    fn render_launcher(&mut self, ctx: &egui::Context) {
        if self.host_handle.is_some() {
            ctx.request_repaint_after(Duration::from_millis(500));
        }

        egui::CentralPanel::default().show(ctx, |ui| {
            ui.add_space(4.0);
            // En-tête : Logo SVG + Titre + Sélecteur de rôle
            ui.horizontal(|ui| {
                let logo = self.logo_tex.get_or_insert_with(|| {
                    ctx.load_texture("rdx_logo", icon::color_image(64), TextureOptions::LINEAR)
                });
                ui.add(egui::Image::new((logo.id(), Vec2::splat(30.0))));
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 1.0;
                    ui.label(RichText::new("RDX").size(18.0).strong());
                    ui.label(RichText::new("Bureau distant pair-à-pair chiffré").size(11.5).color(TEXT_MUTED));
                });

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let host_active = self.host_handle.is_some();
                    let host_lbl = if host_active { "● Ce poste" } else { "Ce poste" };
                    if ui
                        .add(
                            egui::Button::new(RichText::new(host_lbl).size(13.0))
                                .selected(self.tab == Tab::Host)
                                .min_size(Vec2::new(92.0, 30.0)),
                        )
                        .clicked()
                    {
                        self.tab = Tab::Host;
                    }
                    if ui
                        .add(
                            egui::Button::new(RichText::new("Contrôler").size(13.0))
                                .selected(self.tab == Tab::Control)
                                .min_size(Vec2::new(92.0, 30.0)),
                        )
                        .clicked()
                    {
                        self.tab = Tab::Control;
                    }
                });
            });

            ui.add_space(10.0);
            ui.separator();
            ui.add_space(8.0);

            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| match self.tab {
                Tab::Control => self.render_control_tab(ctx, ui),
                Tab::Host => self.render_host_tab(ctx, ui),
            });
        });
    }

    fn render_control_tab(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        let is_connecting = self.connect_job.is_some();

        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Clé du poste distant").size(13.0).strong());
                if let Ok(k) = config::parse_key32(&self.remote_key_input) {
                    let fp = format!("{}…{}", hex::encode(&k[..2]).to_uppercase(), hex::encode(&k[30..]).to_uppercase());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(RichText::new(format!("Empreinte {fp}")).size(11.5).color(OK_GREEN));
                    });
                }
            });
            ui.horizontal(|ui| {
                let edit = egui::TextEdit::singleline(&mut self.remote_key_input)
                    .font(egui::TextStyle::Monospace)
                    .hint_text("Colle ici la clé publique du PC école (64 caractères)…")
                    .desired_width(ui.available_width() - 72.0);
                if ui.add_enabled(!is_connecting, edit).changed() {
                    self.persist_conf();
                }
                if ui.add_enabled(!is_connecting, egui::Button::new("Coller")).clicked() {
                    if let Ok(clip) = get_clipboard_text(ctx) {
                        self.remote_key_input = clip.trim().to_string();
                        self.persist_conf();
                    }
                }
            });

            ui.add_space(6.0);
            ui.label(RichText::new("Code de double authentification (2FA)").size(13.0).strong());
            let mut enter_pressed = false;
            ui.horizontal(|ui| {
                let totp_edit = egui::TextEdit::singleline(&mut self.totp_input)
                    .font(egui::FontId::monospace(18.0))
                    .hint_text("000000")
                    .desired_width(140.0);
                let r = ui.add_enabled(!is_connecting, totp_edit);
                if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    enter_pressed = true;
                }
                ui.label(RichText::new("Code à 6 chiffres (Google Authenticator, Aegis…)").size(12.0).color(TEXT_MUTED));
            });

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui
                    .checkbox(&mut self.start_fullscreen, "Démarrer directement en plein écran")
                    .changed()
                {
                    self.persist_conf();
                }
            });

            ui.add_space(8.0);
            if let Some(ref job) = self.connect_job {
                let status_txt = match &*job.lock().unwrap() {
                    ConnectJob::Running(s) => s.clone(),
                    _ => "Connexion…".into(),
                };
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(RichText::new(status_txt).size(13.0).color(TEXT_MAIN));
                });
            } else {
                let can_go = config::parse_key32(&self.remote_key_input).is_ok()
                    && self.totp_input.chars().filter(|c| c.is_ascii_digit()).count() == 6;
                let btn = egui::Button::new(RichText::new("Se connecter au poste").size(14.0).strong())
                    .fill(if can_go { ACCENT } else { BG_HOVER })
                    .min_size(Vec2::new(ui.available_width(), 38.0));
                if (ui.add_enabled(can_go, btn).clicked() || (enter_pressed && can_go)) && !is_connecting {
                    self.start_connect(ctx);
                }
            }

            if let Some(ref err) = self.viewer_error {
                ui.add_space(4.0);
                ui.label(RichText::new(err).size(12.5).color(ERR_RED));
            }
        });

        ui.add_space(8.0);

        // Clé de ce poste accessible simplement pour l'appairage initial
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.label(RichText::new("Ma clé publique (à autoriser sur le PC école)").size(12.5).strong());
                    ui.label(
                        RichText::new(short_hex(&self.my_key))
                            .font(egui::FontId::monospace(12.0))
                            .color(TEXT_MUTED),
                    );
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let lbl = if self.is_copied("my_v") { "Copiée ✓" } else { "Copier ma clé" };
                    if ui.button(lbl).clicked() {
                        ctx.copy_text(self.my_key.clone());
                        self.mark_copied("my_v");
                    }
                });
            });
        });

        ui.add_space(8.0);

        // Mode avancé repliable
        let adv_label = if self.show_adv_viewer {
            "▾ Options avancées"
        } else {
            "▸ Options avancées"
        };
        if ui
            .add(egui::Button::new(RichText::new(adv_label).size(12.5).color(TEXT_MUTED)).frame(false))
            .clicked()
        {
            self.show_adv_viewer = !self.show_adv_viewer;
        }

        if self.show_adv_viewer {
            card(ui, |ui| {
                ui.label(RichText::new("Fidélité couleur").size(12.5).strong());
                ui.horizontal(|ui| {
                    if ui.selectable_value(&mut self.color_bits, 32, "32 bits (Sans perte exacte)").clicked() {
                        self.persist_conf();
                    }
                    if ui.selectable_value(&mut self.color_bits, 16, "16 bits (Débit réduit)").clicked() {
                        self.persist_conf();
                    }
                });

                ui.add_space(4.0);
                ui.label(RichText::new("Adaptation aux écrans locaux").size(12.5).strong());
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.scale_mode, ScaleMode::Fit, "Ajuster (ratio conservé)");
                    ui.selectable_value(&mut self.scale_mode, ScaleMode::Native1To1, "Pixel 1:1");
                    ui.selectable_value(&mut self.scale_mode, ScaleMode::Fill, "Remplir");
                });

                ui.add_space(4.0);
                ui.label(RichText::new("Serveur de signalisation UDP").size(12.5).strong());
                ui.horizontal(|ui| {
                    if ui
                        .add(
                            egui::TextEdit::singleline(&mut self.signal_input)
                                .font(egui::TextStyle::Monospace)
                                .desired_width(ui.available_width() - 90.0),
                        )
                        .changed()
                    {
                        self.persist_conf();
                    }
                    if ui.button("Par défaut").clicked() {
                        self.signal_input = DEFAULT_SIGNAL.into();
                        self.persist_conf();
                    }
                });
            });
        }
    }

    fn render_host_tab(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) {
        // 1. Carte d'état du partage en direct
        card(ui, |ui| {
            let (active, status_line, in_sess, stats_txt) = if let Some(ref h) = self.host_handle {
                let st = h.state.lock().unwrap().clone();
                let extra = if st.in_session {
                    format!("{:.0} fps · {:.1} Mb/s", st.fps, st.mbps)
                } else {
                    String::new()
                };
                (true, st.status, st.in_session, extra)
            } else {
                (false, "Partage inactif — ce poste n'est pas joignable.".into(), false, String::new())
            };

            ui.horizontal(|ui| {
                let dot_col = if in_sess {
                    ACCENT
                } else if active {
                    OK_GREEN
                } else {
                    TEXT_MUTED
                };
                let (r, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
                ui.painter().circle_filled(r.center(), 4.5, dot_col);
                ui.label(
                    RichText::new(if in_sess {
                        "Session distante en cours"
                    } else if active {
                        "Partage P2P actif"
                    } else {
                        "Partage arrêté"
                    })
                    .size(14.0)
                    .strong(),
                );
                if !stats_txt.is_empty() {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(RichText::new(stats_txt).size(12.0).color(TEXT_MUTED));
                    });
                }
            });
            ui.label(RichText::new(status_line).size(12.0).color(TEXT_MUTED));

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if active {
                    if ui.button("Arrêter le partage").clicked() {
                        if let Some(h) = self.host_handle.take() {
                            h.stop();
                        }
                    }
                    if ui
                        .add(egui::Button::new(RichText::new("Réduire dans le Tray").strong()).fill(ACCENT))
                        .clicked()
                    {
                        tray::hide_main_window();
                    }
                } else {
                    let btn = egui::Button::new(RichText::new("Activer le partage sur ce poste").size(13.5).strong())
                        .fill(ACCENT)
                        .min_size(Vec2::new(230.0, 34.0));
                    if ui.add(btn).clicked() {
                        self.try_start_host();
                    }
                }
            });

            if let Some(ref err) = self.host_error {
                ui.add_space(4.0);
                ui.label(RichText::new(err).size(12.5).color(ERR_RED));
            }
        });

        ui.add_space(8.0);

        // 2. Configuration d'appairage & 2FA
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.label(RichText::new("1. Clé publique de ce poste (à copier sur ton PC maison)").size(12.5).strong());
                    ui.label(
                        RichText::new(short_hex(&self.my_key))
                            .font(egui::FontId::monospace(12.0))
                            .color(TEXT_MUTED),
                    );
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let lbl = if self.is_copied("my_h") { "Copiée ✓" } else { "Copier" };
                    if ui.button(lbl).clicked() {
                        ctx.copy_text(self.my_key.clone());
                        self.mark_copied("my_h");
                    }
                });
            });

            ui.separator();

            ui.label(RichText::new("2. Clé publique du PC autorisé à prendre le contrôle").size(12.5).strong());
            ui.horizontal(|ui| {
                if ui
                    .add(
                        egui::TextEdit::singleline(&mut self.authorized_viewer_input)
                            .font(egui::TextStyle::Monospace)
                            .hint_text("Colle la clé publique de ton PC maison (64 caractères)…")
                            .desired_width(ui.available_width() - 72.0),
                    )
                    .changed()
                {
                    self.persist_conf();
                }
                if ui.button("Coller").clicked() {
                    if let Ok(clip) = get_clipboard_text(ctx) {
                        self.authorized_viewer_input = clip.trim().to_string();
                        self.persist_conf();
                    }
                }
            });

            ui.separator();

            let has_totp = config::has_secret("totp.secret");
            ui.horizontal(|ui| {
                ui.label(RichText::new("3. Double authentification (TOTP)").size(12.5).strong());
                let (badge, col) = if has_totp {
                    ("Configurée", OK_GREEN)
                } else {
                    ("Requise", WARN_AMBER)
                };
                ui.label(RichText::new(badge).size(11.5).color(col));

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if has_totp {
                        let lbl = if self.show_qr { "Masquer QR" } else { "Afficher QR" };
                        if ui.button(lbl).clicked() {
                            self.show_qr = !self.show_qr;
                        }
                        if ui.button("Régénérer").on_hover_text("Crée un nouveau secret 2FA").clicked() {
                            let _ = config::generate_totp_secret();
                            self.qr_tex = None;
                            self.show_qr = true;
                        }
                    } else if ui.add(egui::Button::new("Générer la clé 2FA").fill(ACCENT)).clicked() {
                        let _ = config::generate_totp_secret();
                        self.qr_tex = None;
                        self.show_qr = true;
                    }
                });
            });

            if self.show_qr {
                if let Ok((b32, uri)) = config::totp_b32_and_uri() {
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if let Some(tex) = self.ensure_qr_texture(ctx, &uri) {
                            ui.add(egui::Image::new((tex.id(), Vec2::splat(132.0))));
                        }
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new("Scanne ce QR Code avec ton application 2FA (Google Authenticator, Aegis, Ente Auth).")
                                    .size(12.0)
                                    .color(TEXT_MUTED),
                            );
                            ui.add_space(4.0);
                            ui.label(RichText::new("Clé manuelle :").size(11.5).color(TEXT_MUTED));
                            ui.label(RichText::new(&b32).font(egui::FontId::monospace(12.0)));
                            let clbl = if self.is_copied("b32") { "Clé copiée ✓" } else { "Copier la clé 2FA" };
                            if ui.button(clbl).clicked() {
                                ctx.copy_text(b32);
                                self.mark_copied("b32");
                            }
                        });
                    });
                }
            }
        });

        ui.add_space(8.0);

        // 3. Options système simples (Démarrage auto + Écran par défaut)
        card(ui, |ui| {
            if ui
                .checkbox(
                    &mut self.autostart,
                    "Lancer automatiquement en arrière-plan (Tray) à l'ouverture de ma session",
                )
                .changed()
            {
                if let Err(e) = config::set_autostart(self.autostart) {
                    self.host_error = Some(format!("{e:#}"));
                    self.autostart = config::is_autostart_enabled();
                }
            }

            if !self.local_monitors.is_empty() {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Écran affiché à la connexion :").size(12.5));
                    let current_lbl = if self.default_monitor == MON_ALL {
                        "Tous les écrans".to_string()
                    } else {
                        self.local_monitors
                            .iter()
                            .find(|m| m.id == self.default_monitor)
                            .map(|m| m.detail_label())
                            .unwrap_or_else(|| "Écran 1".into())
                    };
                    let mons_copy = self.local_monitors.clone();
                    let mut changed_mon = false;
                    egui::ComboBox::from_id_salt("host_default_mon")
                        .selected_text(current_lbl)
                        .show_ui(ui, |ui| {
                            for m in &mons_copy {
                                if ui
                                    .selectable_value(&mut self.default_monitor, m.id, m.detail_label())
                                    .clicked()
                                {
                                    changed_mon = true;
                                }
                            }
                            if mons_copy.len() > 1
                                && ui
                                    .selectable_value(&mut self.default_monitor, MON_ALL, "Tous les écrans (Bureau complet)")
                                    .clicked()
                            {
                                changed_mon = true;
                            }
                        });
                    if changed_mon {
                        self.persist_conf();
                    }
                });
            }
        });

        ui.add_space(8.0);

        // 4. Options avancées Host
        let adv_label = if self.show_adv_host {
            "▾ Options avancées"
        } else {
            "▸ Options avancées"
        };
        if ui
            .add(egui::Button::new(RichText::new(adv_label).size(12.5).color(TEXT_MUTED)).frame(false))
            .clicked()
        {
            self.show_adv_host = !self.show_adv_host;
        }

        if self.show_adv_host {
            card(ui, |ui| {
                ui.label(RichText::new("Serveur de signalisation UDP").size(12.5).strong());
                ui.horizontal(|ui| {
                    if ui
                        .add(
                            egui::TextEdit::singleline(&mut self.signal_input)
                                .font(egui::TextStyle::Monospace)
                                .desired_width(ui.available_width() - 90.0),
                        )
                        .changed()
                    {
                        self.persist_conf();
                    }
                    if ui.button("Par défaut").clicked() {
                        self.signal_input = DEFAULT_SIGNAL.into();
                        self.persist_conf();
                    }
                });

                ui.add_space(4.0);
                if !self.confirm_regen_id {
                    if ui.button("Régénérer la clé d'identité de ce poste…").clicked() {
                        self.confirm_regen_id = true;
                    }
                } else {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Remplacer la clé actuelle ?").size(12.0).color(WARN_AMBER));
                        if ui.button("Confirmer").clicked() {
                            let (priv_k, pub_k) = crate::crypto::generate_keypair();
                            let _ = config::save_secret("identity.key", &priv_k);
                            self.my_key = hex::encode(pub_k);
                            self.conf.insert("my_key".into(), self.my_key.clone());
                            self.persist_conf();
                            self.confirm_regen_id = false;
                        }
                        if ui.button("Annuler").clicked() {
                            self.confirm_regen_id = false;
                        }
                    });
                }
            });
        }
    }
}

fn card(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::none()
        .fill(BG_SURFACE)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .rounding(Rounding::same(10.0))
        .inner_margin(egui::Margin::same(14.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui);
        });
}

fn short_hex(s: &str) -> String {
    if s.len() > 24 {
        format!("{} … {}", &s[..14], &s[s.len() - 14..])
    } else {
        s.to_string()
    }
}

/// Lecture directe du presse-papiers Unicode Windows (sans dépendance externe).
fn get_clipboard_text(_ctx: &egui::Context) -> anyhow::Result<String> {
    #[link(name = "user32")]
    extern "system" {
        fn OpenClipboard(hWndNewOwner: *mut core::ffi::c_void) -> i32;
        fn CloseClipboard() -> i32;
        fn GetClipboardData(uFormat: u32) -> *mut core::ffi::c_void;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalLock(hMem: *mut core::ffi::c_void) -> *const u16;
        fn GlobalUnlock(hMem: *mut core::ffi::c_void) -> i32;
    }
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            anyhow::bail!("presse-papiers occupé");
        }
        let res = (|| -> anyhow::Result<String> {
            let h = GetClipboardData(13u32); // CF_UNICODETEXT
            if h.is_null() {
                anyhow::bail!("vide");
            }
            let ptr = GlobalLock(h);
            if ptr.is_null() {
                anyhow::bail!("vide");
            }
            let mut len = 0usize;
            while *ptr.add(len) != 0 && len < 4096 {
                len += 1;
            }
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len));
            let _ = GlobalUnlock(h);
            Ok(s)
        })();
        let _ = CloseClipboard();
        res
    }
}
