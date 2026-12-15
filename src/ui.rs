//! Interface Windows 11 Fluent Dark avec icônes vectorielles Lucide (lucide.dev).
//! Zéro caractère Unicode fragile, alignements stricts 32 px, contrôles complets de compression
//! et profondeur couleur (8 / 10 / 12 / 16-bit neutre) et barre plein écran HUD style RDP.
use crate::{
    capture::list_monitors,
    config::{self, Conf},
    host::{self, HostHandle},
    icon::{self, IconCache, Lucide},
    net::DEFAULT_SIGNAL,
    proto::*,
    tray::{self, TrayGuard},
    viewer::{self, ActiveSession},
};
use eframe::egui::{
    self, Align, Color32, FontData, FontDefinitions, FontFamily, FontId, Id, Layout, Margin,
    Pos2, Rect, RichText, Rounding, Sense, Stroke, TextureHandle, TextureOptions, Ui, Vec2,
};
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// Palette Windows 11 Fluent Dark (neutre monochrome, sans dominante bleue)
const W11_BG: Color32 = Color32::from_rgb(28, 28, 28);         // #1C1C1C Mica Dark base
const W11_CARD: Color32 = Color32::from_rgb(37, 37, 37);       // #252525 Card layer
const W11_CARD_BORDER: Color32 = Color32::from_rgb(51, 51, 51);// #333333 Subtle 1px divider
const W11_RECESSED: Color32 = Color32::from_rgb(23, 23, 23);   // #171717 Input & segmented track
const W11_CTRL: Color32 = Color32::from_rgb(45, 45, 45);       // #2D2D2D Standard control
const W11_CTRL_HOVER: Color32 = Color32::from_rgb(56, 56, 56); // #383838 Control hover
const W11_CTRL_BORDER: Color32 = Color32::from_rgb(62, 62, 62);// #3E3E3E Control border
const W11_TEXT: Color32 = Color32::from_rgb(243, 243, 243);    // #F3F3F3 Primary text
const W11_TEXT_SEC: Color32 = Color32::from_rgb(163, 163, 163);// #A3A3A3 Secondary text
const W11_TEXT_DIM: Color32 = Color32::from_rgb(112, 112, 112);// #707070 Muted hint
const W11_ACCENT: Color32 = Color32::from_rgb(0, 120, 212);    // #0078D4 Win11 Accent
const W11_ACCENT_HOVER: Color32 = Color32::from_rgb(26, 136, 224);
const W11_OK: Color32 = Color32::from_rgb(76, 195, 138);       // #4CC38A Calm status green
const W11_WARN: Color32 = Color32::from_rgb(245, 166, 35);
const W11_DANGER: Color32 = Color32::from_rgb(196, 43, 28);    // #C42B1C Win11 Close Red

const CTRL_H: f32 = 32.0;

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
            ScaleMode::Native1To1 => "Pixel 1:1",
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
    icons: IconCache,
    logo_tex: Option<TextureHandle>,

    // Contrôler (Viewer)
    remote_key_input: String,
    totp_input: String,
    start_fullscreen: bool,
    qparams: QualityParams,
    scale_mode: ScaleMode,
    signal_input: String,
    show_adv_viewer: bool,
    connect_job: Option<Arc<Mutex<ConnectJob>>>,
    viewer_error: Option<String>,

    // Partager ce poste (Host)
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

    // Session distante active
    session: Option<ActiveSession>,
    remote_tex: Option<TextureHandle>,
    uploaded_gen: u64,
    is_fullscreen: bool,
    suppress_max_to_fs_until: Instant,
    bar_pinned: bool,
    bar_reveal_until: Instant,
    capture_sys_keys: bool,
    show_remote_cursor: bool,
    last_sent_mouse: (u16, u16),
    last_mouse_send_at: Instant,
    pan_norm: Vec2,

    // Fenêtre & Tray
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
        .with_inner_size([560.0, 650.0])
        .with_min_inner_size([500.0, 540.0])
        .with_icon(Arc::new(icon::window_icon()));

    let opts = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "RDX",
        opts,
        Box::new(move |cc| {
            // Installation immédiate du hook clavier bas niveau sur le thread UI Windows !
            viewer::install_keyboard_hook_on_ui_thread();
            setup_win11_theme(&cc.egui_ctx);
            let mut app = RdxApp::new(conf, my_key, tray_guard, start_in_tray);
            if auto_host || start_in_tray {
                app.tab = Tab::Host;
                app.try_start_host();
            }
            Ok(Box::new(app))
        }),
    )
    .map_err(|e| anyhow::anyhow!("Erreur interface graphique : {e}"))
}

fn setup_win11_theme(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    for main_font in [r"C:\Windows\Fonts\SegoeUIVF.ttf", r"C:\Windows\Fonts\segoeui.ttf"] {
        if let Ok(bytes) = std::fs::read(main_font) {
            fonts.font_data.insert("segoe".into(), Arc::new(FontData::from_owned(bytes)));
            fonts.families.entry(FontFamily::Proportional).or_default().insert(0, "segoe".into());
            break;
        }
    }
    for mono_font in [r"C:\Windows\Fonts\CascadiaMono.ttf", r"C:\Windows\Fonts\consola.ttf"] {
        if let Ok(bytes) = std::fs::read(mono_font) {
            fonts.font_data.insert("mono".into(), Arc::new(FontData::from_owned(bytes)));
            fonts.families.entry(FontFamily::Monospace).or_default().insert(0, "mono".into());
            break;
        }
    }
    ctx.set_fonts(fonts);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = Vec2::new(8.0, 8.0);
    style.spacing.button_padding = Vec2::new(12.0, 6.0);
    style.spacing.window_margin = Margin::same(16.0);
    style.spacing.interact_size = Vec2::new(40.0, CTRL_H);

    let mut vis = egui::Visuals::dark();
    vis.panel_fill = W11_BG;
    vis.window_fill = W11_CARD;
    vis.window_stroke = Stroke::new(1.0_f32, W11_CARD_BORDER);
    vis.window_rounding = Rounding::same(8.0);
    vis.menu_rounding = Rounding::same(8.0);
    vis.extreme_bg_color = W11_RECESSED;
    vis.faint_bg_color = W11_CARD;
    vis.override_text_color = Some(W11_TEXT);
    // Supprime toute bordure blanche parasite sur les éléments sélectionnés !
    vis.selection.bg_fill = Color32::from_rgba_unmultiplied(0, 120, 212, 90);
    vis.selection.stroke = Stroke::new(1.0_f32, W11_ACCENT);

    let r = Rounding::same(6.0);
    vis.widgets.noninteractive.bg_fill = W11_CARD;
    vis.widgets.noninteractive.weak_bg_fill = W11_CARD;
    vis.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, W11_CARD_BORDER);
    vis.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, W11_TEXT);
    vis.widgets.noninteractive.rounding = r;

    vis.widgets.inactive.bg_fill = W11_CTRL;
    vis.widgets.inactive.weak_bg_fill = W11_CTRL;
    vis.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, W11_CTRL_BORDER);
    vis.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, W11_TEXT);
    vis.widgets.inactive.rounding = r;

    vis.widgets.hovered.bg_fill = W11_CTRL_HOVER;
    vis.widgets.hovered.weak_bg_fill = W11_CTRL_HOVER;
    vis.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(80, 80, 80));
    vis.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    vis.widgets.hovered.rounding = r;

    vis.widgets.active.bg_fill = Color32::from_rgb(38, 38, 38);
    vis.widgets.active.weak_bg_fill = Color32::from_rgb(38, 38, 38);
    vis.widgets.active.bg_stroke = Stroke::new(1.0_f32, W11_ACCENT);
    vis.widgets.active.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    vis.widgets.active.rounding = r;

    vis.widgets.open = vis.widgets.hovered;
    style.visuals = vis;
    ctx.set_style(style);
}

impl RdxApp {
    fn new(conf: Conf, my_key: String, tray_guard: TrayGuard, start_in_tray: bool) -> Self {
        let remote_key = conf.get("host_key").cloned().unwrap_or_default();
        let viewer_key = conf.get("viewer_key").cloned().unwrap_or_default();
        let signal = config::signal_server(&conf);
        let codec = conf
            .get("codec_mode")
            .and_then(|s| s.parse::<u8>().ok())
            .map(CodecMode::from_u8)
            .unwrap_or(CodecMode::Hybrid);
        let depth = conf
            .get("bit_depth")
            .and_then(|s| s.parse::<u8>().ok())
            .map(BitDepth::from_u8)
            .unwrap_or(BitDepth::Bpc8);
        let quality = conf
            .get("jpeg_quality")
            .and_then(|s| s.parse::<u8>().ok())
            .map(|q| q.clamp(35, 100))
            .unwrap_or(84);
        let max_fps = conf
            .get("max_fps")
            .and_then(|s| s.parse::<u8>().ok())
            .map(|f| f.clamp(30, 120))
            .unwrap_or(60);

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
            icons: IconCache::default(),
            logo_tex: None,

            remote_key_input: remote_key,
            totp_input: String::new(),
            start_fullscreen: start_fs,
            qparams: QualityParams {
                codec,
                depth,
                quality,
                max_fps,
            },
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
            is_fullscreen: false,
            suppress_max_to_fs_until: Instant::now(),
            bar_pinned: false,
            bar_reveal_until: Instant::now(),
            capture_sys_keys: true,
            show_remote_cursor: true,
            last_sent_mouse: (u16::MAX, u16::MAX),
            last_mouse_send_at: Instant::now(),
            pan_norm: Vec2::splat(0.5),

            hwnd_registered: false,
            start_hidden_in_tray: start_in_tray,
            _tray: tray_guard,
        }
    }

    fn persist_conf(&mut self) {
        self.conf.insert("host_key".into(), self.remote_key_input.trim().into());
        self.conf.insert("viewer_key".into(), self.authorized_viewer_input.trim().into());
        self.conf.insert("signal_server".into(), self.signal_input.trim().into());
        self.conf.insert("codec_mode".into(), (self.qparams.codec as u8).to_string());
        self.conf.insert("bit_depth".into(), (self.qparams.depth as u8).to_string());
        self.conf.insert("jpeg_quality".into(), self.qparams.quality.to_string());
        self.conf.insert("max_fps".into(), self.qparams.max_fps.to_string());
        self.conf.insert("default_monitor".into(), self.default_monitor.to_string());
        self.conf.insert("start_fullscreen".into(), if self.start_fullscreen { "1" } else { "0" }.into());
        let _ = config::save(&self.conf);
    }

    fn sync_live_quality(&mut self) {
        self.persist_conf();
        if let Some(ref sess) = self.session {
            let _ = sess.sender.send_ctrl(self.qparams.encode());
        }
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
        let q = self.qparams;
        let job = Arc::new(Mutex::new(ConnectJob::Running("Initialisation…".into())));
        let job_w = job.clone();
        let ctx_w = ctx.clone();

        std::thread::spawn(move || {
            let res = viewer::connect_session(&signal, &host_key, &totp, q, ctx_w.clone(), |st| {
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
        viewer::set_session_keyboard(true, self.capture_sys_keys, Some(sess.sender.clone()));
        self.totp_input.clear();
        self.remote_tex = None;
        self.uploaded_gen = 0;
        self.bar_reveal_until = Instant::now() + Duration::from_millis(2400);
        self.session = Some(sess);

        if self.start_fullscreen {
            self.set_fullscreen_mode(ctx, true);
        } else {
            self.suppress_max_to_fs_until = Instant::now() + Duration::from_millis(450);
            ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(Vec2::new(1280.0, 760.0)));
        }
    }

    fn leave_session(&mut self, ctx: &egui::Context) {
        viewer::set_session_keyboard(false, self.capture_sys_keys, None);
        self.session = None;
        self.remote_tex = None;
        if self.is_fullscreen {
            self.set_fullscreen_mode(ctx, false);
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(Vec2::new(560.0, 650.0)));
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
                    pixels[(y + pad) * side + (x + pad)] = Color32::from_rgb(18, 18, 18);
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
        if !self.hwnd_registered {
            if let Ok(wh) = frame.window_handle() {
                if let RawWindowHandle::Win32(h) = wh.as_raw() {
                    tray::register_main_hwnd(h.hwnd.get());
                    self.hwnd_registered = true;
                }
            }
            if !self.hwnd_registered {
                viewer::sync_foreground_hwnd_for_tray();
            }
            if self.start_hidden_in_tray {
                self.start_hidden_in_tray = false;
                tray::hide_main_window();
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

        if self.session.is_none()
            && self.host_handle.is_some()
            && ctx.input(|i| i.viewport().close_requested())
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            tray::hide_main_window();
        }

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

// ======================= SESSION DISTANTE & HUD PLEIN ÉCRAN WIN11 =======================

impl RdxApp {
    fn render_active_session(&mut self, ctx: &egui::Context) {
        let connected = self
            .session
            .as_ref()
            .map(|s| s.sender.telemetry.connected.load(Ordering::Relaxed))
            .unwrap_or(false);
        if !connected {
            self.viewer_error = Some("La session distante s'est fermée.".into());
            self.leave_session(ctx);
            return;
        }

        // Maximiser -> bascule automatique en vrai Plein écran sans bordure (comme RDP Windows)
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

        // Upload GPU OpenGL uniquement quand une nouvelle génération d'image est prête
        let (mut fw, mut fh, mut remote_cursor, mut cur_mon_sel) = (0usize, 0usize, (u16::MAX, u16::MAX), 0u8);
        let mut need_upload: Option<(usize, usize, Vec<u8>, u64)> = None;
        if let Some(ref sess) = self.session {
            let fg = sess.frame.lock().unwrap();
            fw = fg.w;
            fh = fg.h;
            remote_cursor = fg.cursor;
            cur_mon_sel = fg.mon_sel;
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
            self.uploaded_gen = gen_id;
        }

        // Détection du bord haut pour la barre auto-masquée
        let pointer_pos = ctx.input(|i| i.pointer.hover_pos().or_else(|| i.pointer.latest_pos()));
        if let Some(pos) = pointer_pos {
            if pos.y <= 5.0 {
                self.bar_reveal_until = Instant::now() + Duration::from_millis(1200);
            }
        }

        let bar_w = (screen_rect.width() - 40.0).clamp(480.0, 800.0);
        let bar_h = 40.0;
        let bar_x = screen_rect.center().x - bar_w * 0.5;
        let active_bar_zone = Rect::from_min_size(Pos2::new(bar_x - 10.0, 0.0), Vec2::new(bar_w + 20.0, bar_h + 10.0));
        let hovering_bar = pointer_pos.map(|p| active_bar_zone.contains(p)).unwrap_or(false);
        let popup_open = ctx.memory(|m| m.any_popup_open());
        if hovering_bar || popup_open {
            self.bar_reveal_until = Instant::now() + Duration::from_millis(700);
        }

        let bar_visible = self.bar_pinned || Instant::now() < self.bar_reveal_until;
        let anim_t = ctx.animate_bool_with_time(Id::new("rdp_hud_anim"), bar_visible, 0.13);

        // Rendu du bureau distant
        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(Color32::from_rgb(10, 10, 10)))
            .show(ctx, |ui| {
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

                        if self.show_remote_cursor && remote_cursor.0 != u16::MAX {
                            let rx = remote_cursor.0 as f32 / 65535.0;
                            let ry = remote_cursor.1 as f32 / 65535.0;
                            if rx >= uv_rect.min.x && rx <= uv_rect.max.x && ry >= uv_rect.min.y && ry <= uv_rect.max.y {
                                let ux = (rx - uv_rect.min.x) / uv_rect.width().max(1e-5);
                                let uy = (ry - uv_rect.min.y) / uv_rect.height().max(1e-5);
                                let cp = Pos2::new(
                                    draw_rect.left() + ux * draw_rect.width(),
                                    draw_rect.top() + uy * draw_rect.height(),
                                );
                                painter.circle_filled(cp, 3.0, Color32::from_rgba_unmultiplied(255, 255, 255, 180));
                                painter.circle_stroke(cp, 3.5, Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(0, 0, 0, 210)));
                            }
                        }

                        let block_mouse = (bar_visible && hovering_bar) || popup_open;
                        if !block_mouse {
                            if let Some(ref sess) = self.session {
                                forward_mouse_events(
                                    ctx,
                                    &resp,
                                    draw_rect,
                                    uv_rect,
                                    &sess.sender,
                                    &mut self.last_sent_mouse,
                                    &mut self.last_mouse_send_at,
                                );
                            }
                        }
                    }
                } else {
                    painter.text(
                        avail.center(),
                        egui::Align2::CENTER_CENTER,
                        "Synchronisation de l'affichage…",
                        FontId::proportional(14.0),
                        W11_TEXT_SEC,
                    );
                }
            });

        // Repère fin au sommet quand la barre est masquée
        if anim_t < 0.05 {
            let pill = Rect::from_center_size(Pos2::new(screen_rect.center().x, 1.5), Vec2::new(72.0, 2.5));
            ctx.layer_painter(egui::LayerId::new(egui::Order::Foreground, Id::new("hud_hint")))
                .rect_filled(pill, Rounding::same(2.0), Color32::from_rgba_unmultiplied(180, 180, 180, 95));
        }

        // Barre supérieure flottante Windows 11
        if anim_t > 0.01 {
            let y_off = -bar_h * (1.0 - anim_t);
            let mut want_disconnect = false;
            let mut want_toggle_fs = false;
            let mut want_minimize = false;
            let mut quality_changed = false;

            egui::Area::new(Id::new("rdx_win11_hud"))
                .order(egui::Order::Foreground)
                .fixed_pos(Pos2::new(bar_x, y_off))
                .show(ctx, |ui| {
                    let hud_frame = egui::Frame::none()
                        .fill(Color32::from_rgba_unmultiplied(30, 30, 30, 246))
                        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(60, 60, 60)))
                        .rounding(Rounding {
                            nw: 0.0,
                            ne: 0.0,
                            sw: 9.0,
                            se: 9.0,
                        })
                        .inner_margin(Margin::symmetric(10.0, 5.0));

                    hud_frame.show(ui, |ui| {
                        ui.set_width(bar_w - 20.0);
                        ui.set_height(28.0);
                        ui.horizontal_centered(|ui| {
                            ui.spacing_mut().item_spacing.x = 5.0;

                            // Statut & télémétrie
                            if let Some(ref sess) = self.session {
                                let tel = &sess.sender.telemetry;
                                let is_relay = tel.is_relay.load(Ordering::Relaxed);
                                let rtt = tel.rtt_ms.load(Ordering::Relaxed);
                                let fps = sess.fps.load(Ordering::Relaxed);
                                let mbps = tel.rx_kbps.load(Ordering::Relaxed) as f32 / 1000.0;

                                let (dot_col, mode_txt) = if is_relay {
                                    (W11_WARN, "Relais")
                                } else {
                                    (W11_OK, "P2P")
                                };
                                status_dot(ui, dot_col);
                                ui.label(
                                    RichText::new(format!("{mode_txt}  {rtt} ms  {fps} fps  {mbps:.1} Mb/s"))
                                        .size(11.5)
                                        .color(W11_TEXT_SEC),
                                );
                            }

                            hud_divider(ui);

                            // Écrans distants
                            if let Some(ref sess) = self.session {
                                let mons = sess.monitors.lock().unwrap().clone();
                                if !mons.is_empty() {
                                    ui.add(self.icons.image(ctx, Lucide::Monitor, 14.0, W11_TEXT_SEC));
                                    for m in &mons {
                                        let active = cur_mon_sel == m.id;
                                        if hud_pill_btn(ui, &format!("{}", m.id + 1), active)
                                            .on_hover_text(m.detail_label())
                                            .clicked()
                                        {
                                            let _ = sess.sender.send_ctrl(vec![SELECT_MONITOR, m.id]);
                                        }
                                    }
                                    if mons.len() > 1 {
                                        let active_all = cur_mon_sel == MON_ALL;
                                        if icon_text_btn(
                                            ui,
                                            ctx,
                                            &mut self.icons,
                                            Lucide::Layers,
                                            "Tous",
                                            24.0,
                                            active_all,
                                        )
                                        .on_hover_text("Bureau étendu complet (tous les écrans)")
                                        .clicked()
                                        {
                                            let _ = sess.sender.send_ctrl(vec![SELECT_MONITOR, MON_ALL]);
                                        }
                                    }
                                    hud_divider(ui);
                                }
                            }

                            // Popover Image, Compression & Couleur (8 / 10 / 12 / 16-bit)
                            let q_summary = format!("{} · {}", self.qparams.codec.short_label(), self.qparams.depth.short_label());
                            let q_btn_id = ui.make_persistent_id("hud_quality_pop");
                            let q_resp = icon_text_btn(
                                ui,
                                ctx,
                                &mut self.icons,
                                Lucide::SlidersHorizontal,
                                &q_summary,
                                26.0,
                                false,
                            );
                            if q_resp.clicked() {
                                ui.memory_mut(|m| m.toggle_popup(q_btn_id));
                            }
                            egui::popup::popup_below_widget(
                                ui,
                                q_btn_id,
                                &q_resp,
                                egui::PopupCloseBehavior::CloseOnClickOutside,
                                |ui| {
                                    ui.set_min_width(300.0);
                                    ui.spacing_mut().item_spacing.y = 8.0;
                                    if render_quality_controls(ui, &mut self.qparams) {
                                        quality_changed = true;
                                    }
                                },
                            );

                            // Ratio / Mise à l'échelle
                            if icon_text_btn(
                                ui,
                                ctx,
                                &mut self.icons,
                                Lucide::Scaling,
                                self.scale_mode.label(),
                                26.0,
                                false,
                            )
                            .on_hover_text("Changer le mode d'adaptation à l'écran")
                            .clicked()
                            {
                                self.scale_mode = self.scale_mode.next();
                            }

                            // Popover Clavier & Actions système
                            let kb_id = ui.make_persistent_id("hud_kb_pop");
                            let kb_resp = hud_icon_btn(ui, ctx, &mut self.icons, Lucide::Keyboard, false, false)
                                .on_hover_text("Clavier & raccourcis Windows");
                            if kb_resp.clicked() {
                                ui.memory_mut(|m| m.toggle_popup(kb_id));
                            }
                            egui::popup::popup_below_widget(
                                ui,
                                kb_id,
                                &kb_resp,
                                egui::PopupCloseBehavior::CloseOnClickOutside,
                                |ui| {
                                    ui.set_min_width(250.0);
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new("Capturer Win & Alt+Tab").size(12.5));
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            if win11_switch(ui, &mut self.capture_sys_keys).changed() {
                                                let snd = self.session.as_ref().map(|s| s.sender.clone());
                                                viewer::set_session_keyboard(true, self.capture_sys_keys, snd);
                                            }
                                        });
                                    });
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new("Afficher le curseur distant").size(12.5));
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            win11_switch(ui, &mut self.show_remote_cursor);
                                        });
                                    });
                                    ui.separator();
                                    if ui.button("Envoyer touche Windows").clicked() {
                                        if let Some(ref sess) = self.session {
                                            viewer::send_win_key(&sess.sender);
                                        }
                                        ui.memory_mut(|m| m.close_popup());
                                    }
                                    if ui.button("Afficher le bureau distant (Win+D)").clicked() {
                                        if let Some(ref sess) = self.session {
                                            viewer::send_show_desktop(&sess.sender);
                                        }
                                        ui.memory_mut(|m| m.close_popup());
                                    }
                                },
                            );

                            // Boutons fenêtre Windows 11 à droite : Pin, Réduire, Fenêtrer, Fermer
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.spacing_mut().item_spacing.x = 3.0;

                                if hud_icon_btn(ui, ctx, &mut self.icons, Lucide::X, false, true)
                                    .on_hover_text("Déconnecter la session")
                                    .clicked()
                                {
                                    want_disconnect = true;
                                }

                                let fs_ic = if self.is_fullscreen {
                                    Lucide::Minimize2
                                } else {
                                    Lucide::Maximize2
                                };
                                let fs_tip = if self.is_fullscreen {
                                    "Quitter le plein écran (Ctrl+Alt+Pause / Ctrl+Alt+F11)"
                                } else {
                                    "Plein écran (Ctrl+Alt+Pause / Ctrl+Alt+F11)"
                                };
                                if hud_icon_btn(ui, ctx, &mut self.icons, fs_ic, false, false)
                                    .on_hover_text(fs_tip)
                                    .clicked()
                                {
                                    want_toggle_fs = true;
                                }

                                if hud_icon_btn(ui, ctx, &mut self.icons, Lucide::Minus, false, false)
                                    .on_hover_text("Réduire dans la barre des tâches")
                                    .clicked()
                                {
                                    want_minimize = true;
                                }

                                let pin_ic = if self.bar_pinned { Lucide::PinOff } else { Lucide::Pin };
                                let pin_tip = if self.bar_pinned {
                                    "Masquer automatiquement la barre"
                                } else {
                                    "Épingler la barre en haut de l'écran"
                                };
                                if hud_icon_btn(ui, ctx, &mut self.icons, pin_ic, self.bar_pinned, false)
                                    .on_hover_text(pin_tip)
                                    .clicked()
                                {
                                    self.bar_pinned = !self.bar_pinned;
                                }
                            });
                        });
                    });
                });

            if quality_changed {
                self.sync_live_quality();
            }
            if want_minimize {
                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
            }
            if want_toggle_fs {
                let next = !self.is_fullscreen;
                self.set_fullscreen_mode(ctx, next);
            }
            if want_disconnect {
                self.leave_session(ctx);
            }
        }
    }
}

// ======================= LANCEUR WINDOWS 11 FLUENT DARK =======================

impl RdxApp {
    fn render_launcher(&mut self, ctx: &egui::Context) {
        if self.host_handle.is_some() {
            ctx.request_repaint_after(Duration::from_millis(500));
        }

        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(W11_BG).inner_margin(Margin::symmetric(20.0, 16.0)))
            .show(ctx, |ui| {
                // Barre d'en-tête Windows 11 sobre : Marque + Sélecteur segmenté encastré
                ui.horizontal(|ui| {
                    let logo = self.logo_tex.get_or_insert_with(|| {
                        ctx.load_texture("rdx_brand", icon::color_image(64), TextureOptions::LINEAR)
                    });
                    ui.add(egui::Image::new((logo.id(), Vec2::splat(28.0))));
                    ui.add_space(2.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        ui.label(RichText::new("RDX").size(16.5).strong());
                        ui.label(RichText::new("Bureau distant pair-à-pair").size(11.5).color(W11_TEXT_SEC));
                    });

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let host_running = self.host_handle.is_some();
                        egui::Frame::none()
                            .fill(W11_RECESSED)
                            .stroke(Stroke::new(1.0_f32, W11_CARD_BORDER))
                            .rounding(Rounding::same(7.0))
                            .inner_margin(Margin::same(3.0))
                            .show(ui, |ui| {
                                ui.spacing_mut().item_spacing.x = 3.0;
                                if segmented_tab(
                                    ui,
                                    ctx,
                                    &mut self.icons,
                                    Lucide::Monitor,
                                    "Ce poste",
                                    self.tab == Tab::Host,
                                    host_running,
                                )
                                .clicked()
                                {
                                    self.tab = Tab::Host;
                                }
                                if segmented_tab(
                                    ui,
                                    ctx,
                                    &mut self.icons,
                                    Lucide::ArrowUpRight,
                                    "Contrôler",
                                    self.tab == Tab::Control,
                                    false,
                                )
                                .clicked()
                                {
                                    self.tab = Tab::Control;
                                }
                            });
                    });
                });

                ui.add_space(14.0);

                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| match self.tab {
                        Tab::Control => self.render_control_tab(ctx, ui),
                        Tab::Host => self.render_host_tab(ctx, ui),
                    });
            });
    }

    fn render_control_tab(&mut self, ctx: &egui::Context, ui: &mut Ui) {
        let busy = self.connect_job.is_some();

        // Carte principale de connexion
        win11_card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Poste distant").size(13.0).strong());
                if let Ok(k) = config::parse_key32(&self.remote_key_input) {
                    let fp = format!(
                        "{}…{}",
                        hex::encode(&k[..2]).to_uppercase(),
                        hex::encode(&k[30..]).to_uppercase()
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(RichText::new(format!("Clé valide ({fp})")).size(11.5).color(W11_TEXT_SEC));
                        status_dot(ui, W11_OK);
                    });
                }
            });

            let mut pasted = None;
            input_with_action_row(
                ui,
                ctx,
                &mut self.icons,
                &mut self.remote_key_input,
                "Clé publique du PC école (64 caractères hexadécimaux)…",
                !busy,
                Lucide::ClipboardPaste,
                "Coller",
                || {
                    if let Ok(clip) = get_clipboard_text() {
                        pasted = Some(clip.trim().to_string());
                    }
                },
            );
            if let Some(val) = pasted {
                self.remote_key_input = val;
                self.persist_conf();
            }

            ui.add_space(6.0);
            ui.label(RichText::new("Code de vérification (2FA)").size(13.0).strong());

            let mut enter_pressed = false;
            ui.horizontal(|ui| {
                let r = styled_text_input(
                    ui,
                    &mut self.totp_input,
                    "000 000",
                    148.0,
                    !busy,
                    FontId::monospace(15.5),
                );
                if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    enter_pressed = true;
                }
                ui.label(
                    RichText::new("Code temporaire à 6 chiffres")
                        .size(12.0)
                        .color(W11_TEXT_SEC),
                );
            });

            ui.add_space(6.0);
            settings_toggle_row(
                ui,
                "Ouvrir en plein écran",
                "Active la barre supérieure auto-masquée dès la connexion",
                &mut self.start_fullscreen,
            );

            ui.add_space(10.0);
            if let Some(ref job) = self.connect_job {
                let st = match &*job.lock().unwrap() {
                    ConnectJob::Running(s) => s.clone(),
                    _ => "Connexion…".into(),
                };
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(RichText::new(st).size(12.5).color(W11_TEXT));
                });
            } else {
                let valid = config::parse_key32(&self.remote_key_input).is_ok()
                    && self.totp_input.chars().filter(|c| c.is_ascii_digit()).count() == 6;
                if (primary_accent_button(ui, "Se connecter", valid).clicked() || (enter_pressed && valid))
                    && !busy
                {
                    self.start_connect(ctx);
                }
            }

            if let Some(ref err) = self.viewer_error {
                ui.add_space(6.0);
                ui.label(RichText::new(err).size(12.0).color(Color32::from_rgb(248, 113, 113)));
            }
        });

        ui.add_space(8.0);

        // Carte identité locale
        win11_card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.label(RichText::new("Identité de ce PC").size(12.5).strong());
                    ui.label(
                        RichText::new(short_hex(&self.my_key))
                            .font(FontId::monospace(11.5))
                            .color(W11_TEXT_SEC),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let copied = self.is_copied("v_id");
                    let (ic, lbl) = if copied {
                        (Lucide::Check, "Copiée")
                    } else {
                        (Lucide::Copy, "Copier ma clé")
                    };
                    if icon_text_btn(ui, ctx, &mut self.icons, ic, lbl, CTRL_H, false).clicked() {
                        ctx.copy_text(self.my_key.clone());
                        self.mark_copied("v_id");
                    }
                });
            });
        });

        ui.add_space(8.0);

        // Panneau repliable Qualité d'image, Couleur & Réseau (avec icône Lucide Chevron)
        if expander_header(
            ui,
            ctx,
            &mut self.icons,
            "Qualité d'image, profondeur couleur & réseau",
            &mut self.show_adv_viewer,
        ) {
            ui.add_space(4.0);
            win11_card(ui, |ui| {
                if render_quality_controls(ui, &mut self.qparams) {
                    self.persist_conf();
                }

                ui.add_space(6.0);
                ui.separator();
                ui.add_space(4.0);

                ui.horizontal(|ui| {
                    ui.label(RichText::new("Adaptation à l'écran").size(12.5));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        for mode in [ScaleMode::Fill, ScaleMode::Native1To1, ScaleMode::Fit] {
                            let sel = self.scale_mode == mode;
                            if hud_pill_btn(ui, mode.label(), sel).clicked() {
                                self.scale_mode = mode;
                            }
                        }
                    });
                });

                ui.add_space(4.0);
                ui.label(RichText::new("Serveur de signalisation UDP").size(12.5));
                let mut reset_sig = false;
                input_with_action_row(
                    ui,
                    ctx,
                    &mut self.icons,
                    &mut self.signal_input,
                    DEFAULT_SIGNAL,
                    true,
                    Lucide::RefreshCw,
                    "Défaut",
                    || reset_sig = true,
                );
                if reset_sig {
                    self.signal_input = DEFAULT_SIGNAL.into();
                    self.persist_conf();
                }
            });
        }
    }

    fn render_host_tab(&mut self, ctx: &egui::Context, ui: &mut Ui) {
        // 1. Carte État du service de partage
        win11_card(ui, |ui| {
            let (active, status_line, in_sess, stats_txt) = if let Some(ref h) = self.host_handle {
                let st = h.state.lock().unwrap().clone();
                let extra = if st.in_session {
                    format!("{:.0} fps · {:.1} Mb/s", st.fps, st.mbps)
                } else {
                    String::new()
                };
                (true, st.status, st.in_session, extra)
            } else {
                (
                    false,
                    "Le partage à distance est désactivé sur ce poste.".into(),
                    false,
                    String::new(),
                )
            };

            ui.horizontal(|ui| {
                let dot_col = if in_sess {
                    W11_ACCENT
                } else if active {
                    W11_OK
                } else {
                    W11_TEXT_DIM
                };
                status_dot(ui, dot_col);
                ui.label(
                    RichText::new(if in_sess {
                        "Session distante active"
                    } else if active {
                        "Partage P2P en veille"
                    } else {
                        "Partage désactivé"
                    })
                    .size(13.5)
                    .strong(),
                );
                if !stats_txt.is_empty() {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(RichText::new(stats_txt).size(12.0).color(W11_TEXT_SEC));
                    });
                }
            });
            ui.label(RichText::new(status_line).size(12.0).color(W11_TEXT_SEC));

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if active {
                    if icon_text_btn(ui, ctx, &mut self.icons, Lucide::Power, "Arrêter", CTRL_H, false).clicked() {
                        if let Some(h) = self.host_handle.take() {
                            h.stop();
                        }
                    }
                    if icon_text_btn(
                        ui,
                        ctx,
                        &mut self.icons,
                        Lucide::EyeOff,
                        "Masquer dans la barre d'état",
                        CTRL_H,
                        true,
                    )
                    .clicked()
                    {
                        tray::hide_main_window();
                    }
                } else if icon_text_btn(
                    ui,
                    ctx,
                    &mut self.icons,
                    Lucide::Power,
                    "Activer le partage",
                    CTRL_H,
                    true,
                )
                .clicked()
                {
                    self.try_start_host();
                }
            });

            if let Some(ref err) = self.host_error {
                ui.add_space(4.0);
                ui.label(RichText::new(err).size(12.0).color(Color32::from_rgb(248, 113, 113)));
            }
        });

        ui.add_space(8.0);

        // 2. Carte Sécurité & Appairage mutuel
        win11_card(ui, |ui| {
            // Étape 1 : Clé de ce poste
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    ui.label(RichText::new("Clé publique de ce poste").size(12.5).strong());
                    ui.label(
                        RichText::new(short_hex(&self.my_key))
                            .font(FontId::monospace(11.5))
                            .color(W11_TEXT_SEC),
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let copied = self.is_copied("h_id");
                    let (ic, lbl) = if copied {
                        (Lucide::Check, "Copiée")
                    } else {
                        (Lucide::Copy, "Copier")
                    };
                    if icon_text_btn(ui, ctx, &mut self.icons, ic, lbl, CTRL_H, false).clicked() {
                        ctx.copy_text(self.my_key.clone());
                        self.mark_copied("h_id");
                    }
                });
            });

            ui.add_space(4.0);
            ui.separator();
            ui.add_space(4.0);

            // Étape 2 : Clé du PC autorisé
            ui.label(RichText::new("Poste autorisé à se connecter").size(12.5).strong());
            let mut pasted_v = None;
            input_with_action_row(
                ui,
                ctx,
                &mut self.icons,
                &mut self.authorized_viewer_input,
                "Clé publique de ton PC personnel (64 caractères)…",
                true,
                Lucide::ClipboardPaste,
                "Coller",
                || {
                    if let Ok(clip) = get_clipboard_text() {
                        pasted_v = Some(clip.trim().to_string());
                    }
                },
            );
            if let Some(val) = pasted_v {
                self.authorized_viewer_input = val;
                self.persist_conf();
            }

            ui.add_space(4.0);
            ui.separator();
            ui.add_space(4.0);

            // Étape 3 : Double authentification TOTP
            let has_totp = config::has_secret("totp.secret");
            ui.horizontal(|ui| {
                ui.add(self.icons.image(
                    ctx,
                    Lucide::ShieldCheck,
                    16.0,
                    if has_totp { W11_OK } else { W11_WARN },
                ));
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 1.0;
                    ui.label(RichText::new("Double authentification (TOTP)").size(12.5).strong());
                    ui.label(
                        RichText::new(if has_totp {
                            "Active — code requis à chaque session"
                        } else {
                            "Non configurée — génère une clé 2FA"
                        })
                        .size(11.5)
                        .color(W11_TEXT_SEC),
                    );
                });

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if has_totp {
                        let qr_lbl = if self.show_qr { "Masquer" } else { "QR Code" };
                        if icon_text_btn(ui, ctx, &mut self.icons, Lucide::QrCode, qr_lbl, CTRL_H, false).clicked() {
                            self.show_qr = !self.show_qr;
                        }
                        if hud_icon_btn(ui, ctx, &mut self.icons, Lucide::RefreshCw, false, false)
                            .on_hover_text("Régénérer un nouveau secret 2FA")
                            .clicked()
                        {
                            let _ = config::generate_totp_secret();
                            self.qr_tex = None;
                            self.show_qr = true;
                        }
                    } else if icon_text_btn(ui, ctx, &mut self.icons, Lucide::QrCode, "Configurer 2FA", CTRL_H, true)
                        .clicked()
                    {
                        let _ = config::generate_totp_secret();
                        self.qr_tex = None;
                        self.show_qr = true;
                    }
                });
            });

            if self.show_qr {
                if let Ok((b32, uri)) = config::totp_b32_and_uri() {
                    ui.add_space(8.0);
                    egui::Frame::none()
                        .fill(W11_RECESSED)
                        .stroke(Stroke::new(1.0_f32, W11_CARD_BORDER))
                        .rounding(Rounding::same(7.0))
                        .inner_margin(Margin::same(12.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                if let Some(tex) = self.ensure_qr_texture(ctx, &uri) {
                                    ui.add(egui::Image::new((tex.id(), Vec2::splat(120.0))));
                                }
                                ui.add_space(6.0);
                                ui.vertical(|ui| {
                                    ui.label(
                                        RichText::new("Scanne ce code avec Google Authenticator, Aegis ou Ente Auth.")
                                            .size(12.0)
                                            .color(W11_TEXT_SEC),
                                    );
                                    ui.add_space(6.0);
                                    ui.label(RichText::new("Saisie manuelle :").size(11.0).color(W11_TEXT_DIM));
                                    ui.label(RichText::new(&b32).font(FontId::monospace(12.0)));
                                    ui.add_space(4.0);
                                    let copied = self.is_copied("b32");
                                    let (ic, lbl) = if copied {
                                        (Lucide::Check, "Clé copiée")
                                    } else {
                                        (Lucide::Copy, "Copier le secret")
                                    };
                                    if icon_text_btn(ui, ctx, &mut self.icons, ic, lbl, 28.0, false).clicked() {
                                        ctx.copy_text(b32);
                                        self.mark_copied("b32");
                                    }
                                });
                            });
                        });
                }
            }
        });

        ui.add_space(8.0);

        // 3. Carte Système & Écran par défaut
        win11_card(ui, |ui| {
            let prev_auto = self.autostart;
            settings_toggle_row(
                ui,
                "Démarrage automatique avec ma session",
                "Lance RDX discrètement dans la zone de notification à la connexion Windows",
                &mut self.autostart,
            );
            if self.autostart != prev_auto {
                if let Err(e) = config::set_autostart(self.autostart) {
                    self.host_error = Some(format!("{e:#}"));
                    self.autostart = config::is_autostart_enabled();
                }
            }

            if !self.local_monitors.is_empty() {
                ui.add_space(4.0);
                ui.separator();
                ui.add_space(4.0);

                let current_lbl = if self.default_monitor == MON_ALL {
                    "Tous les écrans (Bureau étendu)".to_string()
                } else {
                    self.local_monitors
                        .iter()
                        .find(|m| m.id == self.default_monitor)
                        .map(|m| m.detail_label())
                        .unwrap_or_else(|| "Écran 1".into())
                };
                let mons_copy = self.local_monitors.clone();
                let mut changed = false;

                ui.horizontal(|ui| {
                    ui.label(RichText::new("Écran partagé par défaut").size(12.5));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        win11_dropdown(
                            ui,
                            ctx,
                            &mut self.icons,
                            "host_mon_drop",
                            &current_lbl,
                            245.0,
                            |ui| {
                                for m in &mons_copy {
                                    if ui
                                        .selectable_value(&mut self.default_monitor, m.id, m.detail_label())
                                        .clicked()
                                    {
                                        changed = true;
                                        ui.memory_mut(|mem| mem.close_popup());
                                    }
                                }
                                if mons_copy.len() > 1
                                    && ui
                                        .selectable_value(
                                            &mut self.default_monitor,
                                            MON_ALL,
                                            "Tous les écrans (Bureau étendu)",
                                        )
                                        .clicked()
                                {
                                    changed = true;
                                    ui.memory_mut(|mem| mem.close_popup());
                                }
                            },
                        );
                    });
                });
                if changed {
                    self.persist_conf();
                }
            }
        });

        ui.add_space(8.0);

        // 4. Options avancées Host
        if expander_header(ui, ctx, &mut self.icons, "Options réseau & identité", &mut self.show_adv_host) {
            ui.add_space(4.0);
            win11_card(ui, |ui| {
                ui.label(RichText::new("Serveur de signalisation UDP").size(12.5));
                let mut reset_sig = false;
                input_with_action_row(
                    ui,
                    ctx,
                    &mut self.icons,
                    &mut self.signal_input,
                    DEFAULT_SIGNAL,
                    true,
                    Lucide::RefreshCw,
                    "Défaut",
                    || reset_sig = true,
                );
                if reset_sig {
                    self.signal_input = DEFAULT_SIGNAL.into();
                    self.persist_conf();
                }

                ui.add_space(6.0);
                if !self.confirm_regen_id {
                    if icon_text_btn(
                        ui,
                        ctx,
                        &mut self.icons,
                        Lucide::RefreshCw,
                        "Régénérer la clé cryptographique de ce poste",
                        CTRL_H,
                        false,
                    )
                    .clicked()
                    {
                        self.confirm_regen_id = true;
                    }
                } else {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Remplacer définitivement la clé ?").size(12.0).color(W11_WARN));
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

// ======================= COMPOSANTS VISUELS WINDOWS 11 =======================

fn render_quality_controls(ui: &mut Ui, q: &mut QualityParams) -> bool {
    let before = *q;

    ui.label(RichText::new("Compression du flux").size(12.0).color(W11_TEXT_SEC));
    ui.vertical(|ui| {
        ui.spacing_mut().item_spacing.y = 4.0;
        for mode in [CodecMode::Hybrid, CodecMode::Dct444, CodecMode::Dct420, CodecMode::Lossless] {
            let selected = q.codec == mode;
            if radio_row(ui, mode.label(), selected).clicked() {
                q.codec = mode;
            }
        }
    });

    ui.add_space(4.0);
    ui.label(
        RichText::new("Profondeur couleur (quantification neutre symétrique)")
            .size(12.0)
            .color(W11_TEXT_SEC),
    );
    ui.horizontal_wrapped(|ui| {
        for depth in [BitDepth::Bpc8, BitDepth::Bpc10, BitDepth::Bpc12, BitDepth::Fast16] {
            let sel = q.depth == depth;
            if hud_pill_btn(ui, depth.short_label(), sel)
                .on_hover_text(depth.label())
                .clicked()
            {
                q.depth = depth;
            }
        }
    });

    if q.codec != CodecMode::Lossless {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("Qualité mouvement").size(12.0).color(W11_TEXT_SEC));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(RichText::new(format!("{} %", q.quality)).size(12.0).strong());
                let mut val = q.quality as f32;
                if ui.add(egui::Slider::new(&mut val, 35.0..=100.0).show_value(false)).changed() {
                    q.quality = val.round() as u8;
                }
            });
        });
    }

    ui.add_space(2.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new("Cadence maximale").size(12.0).color(W11_TEXT_SEC));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            for fps in [120u8, 90, 60, 30] {
                if hud_pill_btn(ui, &format!("{fps}"), q.max_fps == fps).clicked() {
                    q.max_fps = fps;
                }
            }
        });
    });

    *q != before
}

fn radio_row(ui: &mut Ui, label: &str, selected: bool) -> egui::Response {
    let desired = Vec2::new(ui.available_width(), 28.0);
    let (rect, resp) = ui.allocate_exact_size(desired, Sense::click());
    let bg = if selected {
        W11_CTRL_HOVER
    } else if resp.hovered() {
        W11_CTRL
    } else {
        Color32::TRANSPARENT
    };
    ui.painter().rect_filled(rect, Rounding::same(5.0), bg);
    let c = Pos2::new(rect.left() + 13.0, rect.center().y);
    if selected {
        ui.painter().circle_filled(c, 5.5, W11_ACCENT);
        ui.painter().circle_filled(c, 2.2, Color32::WHITE);
    } else {
        ui.painter().circle_stroke(c, 5.5, Stroke::new(1.2_f32, W11_TEXT_SEC));
    }
    ui.painter().text(
        Pos2::new(rect.left() + 27.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        label,
        FontId::proportional(12.5),
        if selected { W11_TEXT } else { W11_TEXT_SEC },
    );
    resp
}

fn win11_card(ui: &mut Ui, add_contents: impl FnOnce(&mut Ui)) {
    egui::Frame::none()
        .fill(W11_CARD)
        .stroke(Stroke::new(1.0_f32, W11_CARD_BORDER))
        .rounding(Rounding::same(8.0))
        .inner_margin(Margin::same(14.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui);
        });
}

fn status_dot(ui: &mut Ui, color: Color32) {
    let (r, _) = ui.allocate_exact_size(Vec2::splat(8.0), Sense::hover());
    ui.painter().circle_filled(r.center(), 3.8, color);
}

fn hud_divider(ui: &mut Ui) {
    let (r, _) = ui.allocate_exact_size(Vec2::new(6.0, 16.0), Sense::hover());
    ui.painter().line_segment(
        [Pos2::new(r.center().x, r.top()), Pos2::new(r.center().x, r.bottom())],
        Stroke::new(1.0_f32, W11_CARD_BORDER),
    );
}

/// Interrupteur à bascule (Toggle Switch) authentique Windows 11.
fn win11_switch(ui: &mut Ui, on: &mut bool) -> egui::Response {
    let size = Vec2::new(38.0, 20.0);
    let (rect, mut resp) = ui.allocate_exact_size(size, Sense::click());
    if resp.clicked() {
        *on = !*on;
        resp.mark_changed();
    }
    let t = ui.ctx().animate_bool_with_time(resp.id, *on, 0.12);
    let fill = if *on {
        if resp.hovered() { W11_ACCENT_HOVER } else { W11_ACCENT }
    } else if resp.hovered() {
        W11_CTRL_HOVER
    } else {
        W11_RECESSED
    };
    let stroke = if *on {
        Stroke::NONE
    } else {
        Stroke::new(1.2_f32, Color32::from_rgb(122, 122, 122))
    };
    ui.painter().rect(rect, Rounding::same(10.0), fill, stroke);
    let thumb_x = egui::lerp((rect.left() + 10.0)..=(rect.right() - 10.0), t);
    let thumb_col = if *on { Color32::WHITE } else { Color32::from_rgb(195, 195, 195) };
    ui.painter().circle_filled(Pos2::new(thumb_x, rect.center().y), 6.2, thumb_col);
    resp
}

fn settings_toggle_row(ui: &mut Ui, title: &str, subtitle: &str, on: &mut bool) {
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 1.0;
            ui.label(RichText::new(title).size(12.5));
            ui.label(RichText::new(subtitle).size(11.0).color(W11_TEXT_SEC));
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            win11_switch(ui, on);
        });
    });
}

fn segmented_tab(
    ui: &mut Ui,
    ctx: &egui::Context,
    icons: &mut IconCache,
    icon: Lucide,
    label: &str,
    active: bool,
    live_dot: bool,
) -> egui::Response {
    let desired = Vec2::new(108.0, 28.0);
    let (rect, resp) = ui.allocate_exact_size(desired, Sense::click());
    if active {
        ui.painter().rect(
            rect,
            Rounding::same(5.0),
            W11_CTRL,
            Stroke::new(1.0_f32, W11_CTRL_BORDER),
        );
    } else if resp.hovered() {
        ui.painter().rect_filled(rect, Rounding::same(5.0), Color32::from_rgb(31, 31, 31));
    }
    let fg = if active { W11_TEXT } else { W11_TEXT_SEC };
    let ic_tex = icons.get(ctx, icon);
    let ic_rect = Rect::from_center_size(Pos2::new(rect.left() + 20.0, rect.center().y), Vec2::splat(14.0));
    ui.painter()
        .image(ic_tex.id(), ic_rect, Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)), fg);
    ui.painter().text(
        Pos2::new(rect.left() + 33.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        label,
        FontId::proportional(12.5),
        fg,
    );
    if live_dot {
        ui.painter()
            .circle_filled(Pos2::new(rect.right() - 11.0, rect.center().y), 3.2, W11_OK);
    }
    resp
}

#[allow(clippy::too_many_arguments)]
fn icon_text_btn(
    ui: &mut Ui,
    ctx: &egui::Context,
    icons: &mut IconCache,
    icon: Lucide,
    label: &str,
    height: f32,
    accent: bool,
) -> egui::Response {
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_string(), FontId::proportional(12.5), W11_TEXT);
    let width = galley.size().x + 38.0;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), Sense::click());
    let (fill, stroke) = if accent {
        let f = if resp.hovered() { W11_ACCENT_HOVER } else { W11_ACCENT };
        (f, Stroke::NONE)
    } else {
        let f = if resp.hovered() { W11_CTRL_HOVER } else { W11_CTRL };
        (f, Stroke::new(1.0_f32, W11_CTRL_BORDER))
    };
    ui.painter().rect(rect, Rounding::same(6.0), fill, stroke);
    let fg = if accent { Color32::WHITE } else { W11_TEXT };
    let tex = icons.get(ctx, icon);
    let ic_rect = Rect::from_center_size(Pos2::new(rect.left() + 16.0, rect.center().y), Vec2::splat(14.5));
    ui.painter()
        .image(tex.id(), ic_rect, Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)), fg);
    ui.painter().text(
        Pos2::new(rect.left() + 29.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        label,
        FontId::proportional(12.5),
        fg,
    );
    resp
}

fn hud_icon_btn(
    ui: &mut Ui,
    ctx: &egui::Context,
    icons: &mut IconCache,
    icon: Lucide,
    selected: bool,
    danger_hover: bool,
) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(28.0, 26.0), Sense::click());
    let fill = if danger_hover && resp.hovered() {
        W11_DANGER
    } else if selected {
        W11_ACCENT
    } else if resp.hovered() {
        W11_CTRL_HOVER
    } else {
        Color32::TRANSPARENT
    };
    ui.painter().rect_filled(rect, Rounding::same(5.0), fill);
    let fg = if selected || (danger_hover && resp.hovered()) {
        Color32::WHITE
    } else {
        W11_TEXT
    };
    let tex = icons.get(ctx, icon);
    let ic_rect = Rect::from_center_size(rect.center(), Vec2::splat(14.5));
    ui.painter()
        .image(tex.id(), ic_rect, Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)), fg);
    resp
}

fn hud_pill_btn(ui: &mut Ui, label: &str, selected: bool) -> egui::Response {
    let galley = ui
        .painter()
        .layout_no_wrap(label.to_string(), FontId::proportional(12.0), W11_TEXT);
    let w = (galley.size().x + 16.0).max(26.0);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 24.0), Sense::click());
    let (fill, stroke, fg) = if selected {
        (W11_ACCENT, Stroke::NONE, Color32::WHITE)
    } else if resp.hovered() {
        (W11_CTRL_HOVER, Stroke::new(1.0_f32, W11_CTRL_BORDER), W11_TEXT)
    } else {
        (W11_CTRL, Stroke::new(1.0_f32, W11_CARD_BORDER), W11_TEXT_SEC)
    };
    ui.painter().rect(rect, Rounding::same(5.0), fill, stroke);
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        FontId::proportional(12.0),
        fg,
    );
    resp
}

fn primary_accent_button(ui: &mut Ui, label: &str, enabled: bool) -> egui::Response {
    let desired = Vec2::new(ui.available_width(), 36.0);
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let (rect, resp) = ui.allocate_exact_size(desired, sense);
    let fill = if !enabled {
        Color32::from_rgb(42, 42, 42)
    } else if resp.hovered() {
        W11_ACCENT_HOVER
    } else {
        W11_ACCENT
    };
    ui.painter().rect_filled(rect, Rounding::same(6.0), fill);
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        label,
        FontId::proportional(13.5),
        if enabled { Color32::WHITE } else { W11_TEXT_DIM },
    );
    resp
}

fn styled_text_input(
    ui: &mut Ui,
    value: &mut String,
    hint: &str,
    width: f32,
    enabled: bool,
    font: FontId,
) -> egui::Response {
    ui.allocate_ui_with_layout(
        Vec2::new(width, CTRL_H),
        Layout::left_to_right(Align::Center),
        |ui| {
            let edit = egui::TextEdit::singleline(value)
                .font(font)
                .hint_text(RichText::new(hint).color(W11_TEXT_DIM))
                .margin(Margin::symmetric(10.0, 7.0))
                .desired_width(width);
            ui.add_enabled(enabled, edit)
        },
    )
    .inner
}

#[allow(clippy::too_many_arguments)]
fn input_with_action_row(
    ui: &mut Ui,
    ctx: &egui::Context,
    icons: &mut IconCache,
    value: &mut String,
    hint: &str,
    enabled: bool,
    btn_icon: Lucide,
    btn_label: &str,
    on_click: impl FnOnce(),
) {
    let btn_w = 88.0;
    let spacing = 8.0;
    let input_w = (ui.available_width() - btn_w - spacing).max(120.0);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = spacing;
        styled_text_input(ui, value, hint, input_w, enabled, FontId::monospace(12.0));
        let r = icon_text_btn(ui, ctx, icons, btn_icon, btn_label, CTRL_H, false);
        if enabled && r.clicked() {
            on_click();
        }
    });
}

fn win11_dropdown(
    ui: &mut Ui,
    ctx: &egui::Context,
    icons: &mut IconCache,
    id_salt: &str,
    current_label: &str,
    width: f32,
    menu_contents: impl FnOnce(&mut Ui),
) {
    let pop_id = ui.make_persistent_id(id_salt);
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, CTRL_H), Sense::click());
    let fill = if resp.hovered() { W11_CTRL_HOVER } else { W11_CTRL };
    ui.painter()
        .rect(rect, Rounding::same(6.0), fill, Stroke::new(1.0_f32, W11_CTRL_BORDER));
    ui.painter().text(
        Pos2::new(rect.left() + 11.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        current_label,
        FontId::proportional(12.0),
        W11_TEXT,
    );
    let chev = icons.get(ctx, Lucide::ChevronDown);
    let ic_rect = Rect::from_center_size(Pos2::new(rect.right() - 15.0, rect.center().y), Vec2::splat(14.0));
    ui.painter().image(
        chev.id(),
        ic_rect,
        Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
        W11_TEXT_SEC,
    );
    if resp.clicked() {
        ui.memory_mut(|m| m.toggle_popup(pop_id));
    }
    egui::popup::popup_below_widget(
        ui,
        pop_id,
        &resp,
        egui::PopupCloseBehavior::CloseOnClickOutside,
        |ui| {
            ui.set_min_width(width);
            menu_contents(ui);
        },
    );
}

fn expander_header(
    ui: &mut Ui,
    ctx: &egui::Context,
    icons: &mut IconCache,
    title: &str,
    open: &mut bool,
) -> bool {
    let desired = Vec2::new(ui.available_width(), 28.0);
    let (rect, resp) = ui.allocate_exact_size(desired, Sense::click());
    if resp.clicked() {
        *open = !*open;
    }
    if resp.hovered() {
        ui.painter().rect_filled(rect, Rounding::same(6.0), Color32::from_rgb(34, 34, 34));
    }
    let ic = if *open {
        Lucide::ChevronDown
    } else {
        Lucide::ChevronRight
    };
    let tex = icons.get(ctx, ic);
    let ic_rect = Rect::from_center_size(Pos2::new(rect.left() + 10.0, rect.center().y), Vec2::splat(15.0));
    ui.painter().image(
        tex.id(),
        ic_rect,
        Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
        W11_TEXT_SEC,
    );
    ui.painter().text(
        Pos2::new(rect.left() + 24.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        title,
        FontId::proportional(12.5),
        W11_TEXT_SEC,
    );
    *open
}

// ======================= GÉOMÉTRIE D'ÉCRAN & COALESCENCE SOURIS =======================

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
            (draw_rect, Rect::from_min_size(Pos2::new(u0, v0), Vec2::new(uv_w, uv_h)))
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
    last_send_at: &mut Instant,
) {
    let mut target_xy: Option<(u16, u16)> = None;
    if let Some(pos) = resp.hover_pos().or_else(|| ctx.input(|i| i.pointer.interact_pos())) {
        if draw_rect.width() > 1.0 && draw_rect.height() > 1.0 {
            let lx = ((pos.x - draw_rect.left()) / draw_rect.width()).clamp(0.0, 1.0);
            let ly = ((pos.y - draw_rect.top()) / draw_rect.height()).clamp(0.0, 1.0);
            let gx = (uv_rect.min.x + lx * uv_rect.width()).clamp(0.0, 1.0);
            let gy = (uv_rect.min.y + ly * uv_rect.height()).clamp(0.0, 1.0);
            target_xy = Some(((gx * 65535.0).round() as u16, (gy * 65535.0).round() as u16));
        }
    }

    let has_click_or_wheel = ctx.input(|i| {
        i.events
            .iter()
            .any(|e| matches!(e, egui::Event::PointerButton { .. } | egui::Event::MouseWheel { .. }))
    });

    // Coalescence 250 Hz (4 ms) pour le drag & drop haute fréquence, ou immédiate avant un clic !
    if let Some((nx, ny)) = target_xy {
        if (nx, ny) != *last_sent && (has_click_or_wheel || last_send_at.elapsed() >= Duration::from_millis(4)) {
            *last_sent = (nx, ny);
            *last_send_at = Instant::now();
            let mut m = Vec::with_capacity(5);
            m.push(MOUSE_MOVE);
            m.extend_from_slice(&nx.to_le_bytes());
            m.extend_from_slice(&ny.to_le_bytes());
            let _ = sender.send_ctrl(m);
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

fn short_hex(s: &str) -> String {
    if s.len() > 28 {
        format!("{} … {}", &s[..14], &s[s.len() - 14..])
    } else {
        s.to_string()
    }
}

fn get_clipboard_text() -> anyhow::Result<String> {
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
            let h = GetClipboardData(13u32);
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
