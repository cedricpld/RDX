//! Interface native style Windows 11 Settings / PowerToys (WinUI 3 Dark) :
//!   - Barre latérale gauche avec indicateur actif animé (#60CDFF) et transitions fluides
//!   - Lignes de réglages #2B2B2B à géométrie explicite (`Rect`) : aucun débordement possible
//!   - Barre supérieure plein écran fidèle au RDP Windows 11 (Épingle, Cadenas, Signal, Nom du PC, —, ❐, ✕
//!     + accès direct Écrans et panneau flottant Réglages avancés)
use crate::{
    capture::list_monitors,
    clipboard,
    config::{self, AuthorizedPeer, Conf},
    host::{self, HostHandle},
    icon::{self, IconCache, Lucide},
    net::DEFAULT_SIGNAL,
    proto::*,
    tray::{self, TrayAction, TrayGuard},
    viewer::{self, ActiveSession},
};
use eframe::egui::{
    self, Align2, Color32, FontData, FontDefinitions, FontFamily, FontId, Id, Margin, Pos2, Rect,
    RichText, Rounding, Sense, Stroke, TextureHandle, TextureOptions, Ui, Vec2,
};
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// Palette exacte échantillonnée sur Windows 11 Settings & PowerToys (Images 2, 3, 4)
const W_BG: Color32 = Color32::from_rgb(32, 32, 32);          // #202020 Fond principal WinUI 3
const W_SIDEBAR: Color32 = Color32::from_rgb(28, 28, 28);     // #1C1C1C Rail de navigation
const W_CARD: Color32 = Color32::from_rgb(43, 43, 43);        // #2B2B2B Ligne de réglage PowerToys
const W_CARD_HOVER: Color32 = Color32::from_rgb(49, 49, 49);  // #313131 Survol subtil
const W_CARD_BORDER: Color32 = Color32::from_rgb(48, 48, 48); // #303030 Contour quasi-invisible
const W_INPUT: Color32 = Color32::from_rgb(25, 25, 25);       // #191919 Champ texte encastré
const W_BTN: Color32 = Color32::from_rgb(54, 54, 54);         // #363636 Bouton standard neutre
const W_BTN_HOVER: Color32 = Color32::from_rgb(64, 64, 64);   // #404040 Survol bouton
const W_BTN_PRESS: Color32 = Color32::from_rgb(44, 44, 44);   // #2C2C2C Enfoncement clic
const W_BTN_BORDER: Color32 = Color32::from_rgb(60, 60, 60);  // #3C3C3C Contour très discret
const W_TEXT: Color32 = Color32::from_rgb(245, 245, 245);     // #F5F5F5 Texte principal
const W_SUBTEXT: Color32 = Color32::from_rgb(158, 158, 158);  // #9E9E9E Sous-titre gris neutre
const W_DIM: Color32 = Color32::from_rgb(112, 112, 112);      // #707070 Texte désactivé / indice
const W_ACCENT: Color32 = Color32::from_rgb(76, 194, 255);    // #4CC2FF Accent Windows 11 Dark
const W_ACCENT_HOVER: Color32 = Color32::from_rgb(110, 207, 255);
const W_ACCENT_PRESS: Color32 = Color32::from_rgb(54, 166, 224);
const W_ACCENT_TEXT: Color32 = Color32::from_rgb(12, 22, 30); // Texte sombre sur bouton #4CC2FF WinUI 3
const W_OK: Color32 = Color32::from_rgb(108, 203, 95);        // #6CCB5F Point vert statut Win11 Settings
const W_CLOSE_RED: Color32 = Color32::from_rgb(196, 43, 28);  // #C42B1C Fermeture fenêtre Windows 11

#[derive(Clone, Copy, PartialEq, Eq)]
enum NavPage {
    Control = 0,
    Host = 1,
    Display = 2,
    ClipboardNet = 3,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScaleMode {
    Fit,
    Native1To1,
    Fill,
}

impl ScaleMode {
    fn label_tr(self, en: bool) -> &'static str {
        match self {
            ScaleMode::Fit => tr(en, "Ajuster (ratio)", "Fit (ratio)"),
            ScaleMode::Native1To1 => "Pixel 1:1",
            ScaleMode::Fill => tr(en, "Remplir", "Fill"),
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
    page: NavPage,
    page_enter_at: Instant,
    page_dir: f32,
    icons: IconCache,

    // Connexion (Viewer)
    saved_remotes: Vec<AuthorizedPeer>,
    new_remote_name: String,
    rename_remote_buf: String,
    renaming_remote: bool,
    remote_key_input: String,
    totp_input: String,
    start_fullscreen: bool,
    clipboard_sync: bool,
    qparams: QualityParams,
    scale_mode: ScaleMode,
    signal_input: String,
    connect_job: Option<Arc<Mutex<ConnectJob>>>,
    viewer_error: Option<String>,

    // Partage (Host)
    authorized_peers: Vec<AuthorizedPeer>,
    new_peer_name: String,
    new_peer_key: String,
    auto_host_on_start: bool,
    allow_any_2fa: bool,
    default_monitor: u8,
    local_monitors: Vec<MonitorDesc>,
    autostart: bool,
    confirm_regen_id: bool,
    host_handle: Option<HostHandle>,
    host_error: Option<String>,
    qr_tex: Option<(String, TextureHandle)>,
    show_qr: bool,
    totp_import_input: String,
    copied_until: Option<(Instant, &'static str)>,

    // Session active
    session: Option<ActiveSession>,
    remote_tex: Option<TextureHandle>,
    uploaded_gen: u64,
    is_fullscreen: bool,
    suppress_max_to_fs_until: Instant,
    bar_pinned: bool,
    bar_reveal_until: Instant,
    bar_x_offset: f32,
    bar_drag_accum: Vec2,
    show_flyout_settings: bool,
    capture_sys_keys: bool,
    show_remote_cursor: bool,
    last_sent_mouse: (u16, u16),
    last_mouse_send_at: Instant,
    pan_norm: Vec2,

    // Fenêtre & Tray
    hwnd_registered: bool,
    start_hidden_in_tray: bool,
    lang_en: bool,
    dev_hud: bool,
    service_installed: bool,
    quitting: bool,
    _tray: TrayGuard,
}

pub fn launch_gui(start_in_tray: bool, auto_host: bool) -> anyhow::Result<()> {
    // Lance le thread dédié `GetMessageW` du hook clavier AVANT OpenGL (évite tout LowLevelHooksTimeout !)
    viewer::start_keyboard_subsystem();
    let _ = std::fs::remove_file(std::env::current_exe()?.with_file_name("remdx.update.exe"));

    let (_, _, my_key) = config::ensure_identity()?;
    let conf = config::load();
    let tray_guard = tray::spawn_tray();

    let viewport = egui::ViewportBuilder::default()
        .with_title("RemDX")
        .with_inner_size([790.0, 530.0])
        .with_min_inner_size([660.0, 450.0])
        .with_icon(Arc::new(icon::window_icon()));

    let opts = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "RemDX",
        opts,
        Box::new(move |cc| {
            setup_winui3_visuals(&cc.egui_ctx);
            crate::update::spawn_checker(cc.egui_ctx.clone());
            let mut app = RdxApp::new(conf, my_key, tray_guard, start_in_tray);
            let ready_for_host = !app.authorized_peers.is_empty() && config::has_secret("totp.secret");
            if auto_host || start_in_tray || (app.auto_host_on_start && ready_for_host) {
                if start_in_tray || auto_host {
                    app.page = NavPage::Host;
                }
                app.try_start_host();
            }
            Ok(Box::new(app))
        }),
    )
    .map_err(|e| anyhow::anyhow!("Erreur interface graphique : {e}"))
}

fn setup_winui3_visuals(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    // Utilise segoeui.ttf léger (~1 Mo, chargement < 3 ms)
    if let Ok(bytes) = std::fs::read(r"C:\Windows\Fonts\segoeui.ttf") {
        fonts.font_data.insert("segoe".into(), Arc::new(FontData::from_owned(bytes)));
        fonts.families.entry(FontFamily::Proportional).or_default().insert(0, "segoe".into());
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
    style.spacing.item_spacing = Vec2::new(8.0, 4.0);
    style.spacing.button_padding = Vec2::new(12.0, 6.0);
    style.spacing.window_margin = Margin::same(14.0);

    let mut vis = egui::Visuals::dark();
    vis.panel_fill = W_BG;
    vis.window_fill = Color32::from_rgb(38, 38, 38);
    vis.window_stroke = Stroke::new(1.0_f32, Color32::from_rgb(64, 64, 64));
    vis.window_rounding = Rounding::same(8.0);
    vis.menu_rounding = Rounding::same(8.0);
    vis.extreme_bg_color = W_INPUT;
    vis.faint_bg_color = W_CARD;
    vis.override_text_color = Some(W_TEXT);
    vis.selection.bg_fill = Color32::from_rgb(56, 56, 56);
    vis.selection.stroke = Stroke::new(1.0_f32, W_ACCENT);

    let r = Rounding::same(5.0);
    vis.widgets.noninteractive.bg_fill = W_CARD;
    vis.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, W_CARD_BORDER);
    vis.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, W_TEXT);
    vis.widgets.noninteractive.rounding = r;

    vis.widgets.inactive.bg_fill = W_BTN;
    vis.widgets.inactive.weak_bg_fill = W_BTN;
    vis.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, W_BTN_BORDER);
    vis.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, W_TEXT);
    vis.widgets.inactive.rounding = r;

    vis.widgets.hovered.bg_fill = W_BTN_HOVER;
    vis.widgets.hovered.weak_bg_fill = W_BTN_HOVER;
    vis.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(90, 90, 90));
    vis.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    vis.widgets.hovered.rounding = r;

    vis.widgets.active.bg_fill = Color32::from_rgb(46, 46, 46);
    vis.widgets.active.weak_bg_fill = Color32::from_rgb(46, 46, 46);
    vis.widgets.active.bg_stroke = Stroke::new(1.0_f32, W_ACCENT);
    vis.widgets.active.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    vis.widgets.active.rounding = r;

    vis.widgets.open = vis.widgets.hovered;
    style.visuals = vis;
    ctx.set_style(style);
}

impl RdxApp {
    fn new(conf: Conf, my_key: String, tray_guard: TrayGuard, start_in_tray: bool) -> Self {
        let saved_remotes = config::load_saved_remotes(&conf);
        let remote_key = conf
            .get("host_key")
            .cloned()
            .filter(|s| !s.is_empty())
            .or_else(|| saved_remotes.first().map(|r| r.key.clone()))
            .unwrap_or_default();
        let authorized_peers = config::load_authorized_peers(&conf);
        let auto_host_on_start = conf.get("auto_host").map(|v| v != "0").unwrap_or(true);
        let allow_any_2fa = config::is_allow_any_2fa(&conf);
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
        let clip_sync = conf.get("clipboard_sync").map(|v| v != "0").unwrap_or(true);
        let show_cursor = conf.get("show_remote_cursor").map(|v| v == "1").unwrap_or(false);
        let lang_en = conf.get("lang").map(|v| v.eq_ignore_ascii_case("en")).unwrap_or(false);
        let dev_hud = conf.get("dev_hud").map(|v| v == "1").unwrap_or(false);
        let service_installed = crate::service::is_service_installed();
        tray::set_english(lang_en);
        viewer::set_dev_mode(dev_hud);
        let cap_sys = conf.get("capture_sys_keys").map(|v| v != "0").unwrap_or(true);
        let local_monitors = list_monitors().unwrap_or_default();
        let initial_page = if remote_key.is_empty() && !authorized_peers.is_empty() {
            NavPage::Host
        } else {
            NavPage::Control
        };

        Self {
            conf,
            my_key,
            page: initial_page,
            page_enter_at: Instant::now(),
            page_dir: 1.0,
            icons: IconCache::default(),

            saved_remotes,
            new_remote_name: String::new(),
            rename_remote_buf: String::new(),
            renaming_remote: false,
            remote_key_input: remote_key,
            totp_input: String::new(),
            start_fullscreen: start_fs,
            clipboard_sync: clip_sync,
            qparams: QualityParams {
                codec,
                depth,
                quality,
                max_fps,
            },
            scale_mode: ScaleMode::Fit,
            signal_input: signal,
            connect_job: None,
            viewer_error: None,

            authorized_peers,
            new_peer_name: String::new(),
            new_peer_key: String::new(),
            auto_host_on_start,
            allow_any_2fa,
            default_monitor: default_mon,
            local_monitors,
            autostart: config::is_autostart_enabled(),
            confirm_regen_id: false,
            host_handle: None,
            host_error: None,
            qr_tex: None,
            show_qr: false,
            totp_import_input: String::new(),
            copied_until: None,

            session: None,
            remote_tex: None,
            uploaded_gen: 0,
            is_fullscreen: false,
            suppress_max_to_fs_until: Instant::now(),
            bar_pinned: false,
            bar_reveal_until: Instant::now(),
            bar_x_offset: 0.0,
            bar_drag_accum: Vec2::ZERO,
            show_flyout_settings: false,
            capture_sys_keys: cap_sys,
            show_remote_cursor: show_cursor,
            last_sent_mouse: (u16::MAX, u16::MAX),
            last_mouse_send_at: Instant::now(),
            pan_norm: Vec2::splat(0.5),

            hwnd_registered: false,
            start_hidden_in_tray: start_in_tray,
            lang_en,
            dev_hud,
            service_installed,
            quitting: false,
            _tray: tray_guard,
        }
    }

    fn set_page(&mut self, p: NavPage) {
        if self.page != p {
            self.page_dir = if (p as u8) > (self.page as u8) { 1.0 } else { -1.0 };
            self.page = p;
            self.page_enter_at = Instant::now();
        }
    }

    fn persist_conf(&mut self) {
        self.conf.insert("host_key".into(), self.remote_key_input.trim().into());
        config::save_saved_remotes(&mut self.conf, &self.saved_remotes);
        config::save_authorized_peers(&mut self.conf, &self.authorized_peers);
        self.conf.insert("auto_host".into(), if self.auto_host_on_start { "1" } else { "0" }.into());
        self.conf.insert("allow_any_2fa".into(), if self.allow_any_2fa { "1" } else { "0" }.into());
        self.conf.insert("signal_server".into(), self.signal_input.trim().into());
        self.conf.insert("codec_mode".into(), (self.qparams.codec as u8).to_string());
        self.conf.insert("bit_depth".into(), (self.qparams.depth as u8).to_string());
        self.conf.insert("jpeg_quality".into(), self.qparams.quality.to_string());
        self.conf.insert("max_fps".into(), self.qparams.max_fps.to_string());
        self.conf.insert("default_monitor".into(), self.default_monitor.to_string());
        self.conf.insert("start_fullscreen".into(), if self.start_fullscreen { "1" } else { "0" }.into());
        self.conf.insert("clipboard_sync".into(), if self.clipboard_sync { "1" } else { "0" }.into());
        self.conf.insert("show_remote_cursor".into(), if self.show_remote_cursor { "1" } else { "0" }.into());
        self.conf.insert("lang".into(), if self.lang_en { "en" } else { "fr" }.into());
        self.conf.insert("dev_hud".into(), if self.dev_hud { "1" } else { "0" }.into());
        tray::set_english(self.lang_en);
        viewer::set_dev_mode(self.dev_hud);
        self.conf.insert("capture_sys_keys".into(), if self.capture_sys_keys { "1" } else { "0" }.into());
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
        // Si le service Windows SYSTEM (Mode avancé) tourne déjà, ne pas lancer de 2e hôte utilisateur
        // qui volerait la connexion sur le serveur de signalisation.
        if crate::service::is_service_running() {
            tray::set_host_active(true);
            return;
        }
        match host::spawn_background(self.default_monitor) {
            Ok(h) => {
                self.host_handle = Some(h);
                tray::set_host_active(true);
            }
            Err(e) => {
                self.host_error = Some(format!("{e:#}"));
                tray::set_host_active(false);
            }
        }
    }

    fn stop_host(&mut self) {
        if let Some(h) = self.host_handle.take() {
            h.stop();
        }
        tray::set_host_active(false);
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
        let clip_on = self.clipboard_sync;
        let job = Arc::new(Mutex::new(ConnectJob::Running("Initialisation…".into())));
        let job_w = job.clone();
        let ctx_w = ctx.clone();

        std::thread::spawn(move || {
            let res = viewer::connect_session(&signal, &host_key, &totp, q, clip_on, ctx_w.clone(), |st| {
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
        viewer::sync_foreground_hwnd();
        viewer::set_session_keyboard(true, self.capture_sys_keys, Some(sess.sender.clone()));
        self.totp_input.clear();
        self.remote_tex = None;
        self.uploaded_gen = 0;
        self.show_flyout_settings = false;
        self.bar_reveal_until = Instant::now() + Duration::from_millis(2600);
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
        self.show_flyout_settings = false;
        if self.is_fullscreen {
            self.set_fullscreen_mode(ctx, false);
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(Vec2::new(790.0, 530.0)));
    }

    fn set_fullscreen_mode(&mut self, ctx: &egui::Context, enable: bool) {
        self.is_fullscreen = enable;
        self.suppress_max_to_fs_until = Instant::now() + Duration::from_millis(450);
        if enable {
            ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(true));
            viewer::focus_main_window();
            self.bar_reveal_until = Instant::now() + Duration::from_millis(2000);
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
                    pixels[(y + pad) * side + (x + pad)] = Color32::from_rgb(16, 16, 16);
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
        // Attache le HWND Win32 principal (Tray + sous-classe WndProc clavier)
        if !self.hwnd_registered {
            if let Ok(wh) = frame.window_handle() {
                if let RawWindowHandle::Win32(h) = wh.as_raw() {
                    viewer::attach_window_hwnd(h.hwnd.get());
                    self.hwnd_registered = true;
                }
            }
            if !self.hwnd_registered {
                viewer::sync_foreground_hwnd();
            }
            if self.start_hidden_in_tray {
                self.start_hidden_in_tray = false;
                tray::hide_main_window();
            }
        }

        match tray::take_action() {
            TrayAction::Quit => {
                self.quitting = true;
                self.stop_host();
                self.session = None;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                return;
            }
            TrayAction::Restore => {
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            }
            TrayAction::ToggleHost => {
                if self.host_handle.is_some() {
                    self.stop_host();
                } else {
                    self.try_start_host();
                }
            }
            TrayAction::CopyKey => {
                ctx.copy_text(self.my_key.clone());
            }
            TrayAction::CheckUpdate => {
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                crate::update::check_now(ctx.clone());
            }
            TrayAction::None => {}
        }

        // Fermer la fenêtre (X) réduit toujours dans le Tray pour garder l'app disponible en arrière-plan
        // (pour fermer complètement, utiliser « Quitter » dans le clic droit du Tray).
        if !self.quitting && self.session.is_none() && ctx.input(|i| i.viewport().close_requested()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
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
            self.render_settings_shell(ctx);
        }
    }
}

// ======================= BARRE PLEIN ÉCRAN STYLE RDP WINDOWS 11 (IMAGE 4) =======================

impl RdxApp {
    fn render_active_session(&mut self, ctx: &egui::Context) {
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

        // Réattache le HWND si le passage plein écran a modifié la fenêtre
        viewer::sync_foreground_hwnd();

        // Si la fenêtre perd le focus, relâche immédiatement les modificateurs distants (évite Ctrl/Win coincé)
        let is_focused = ctx.input(|i| i.viewport().focused.unwrap_or(true));
        viewer::set_window_focused(is_focused, self.is_fullscreen);
        if !is_focused {
            viewer::release_local_modifiers();
            if let Some(ref sess) = self.session {
                viewer::release_remote_modifiers(&sess.sender);
            }
        }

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

        // Barre RDP Windows 11 :
        // - Quand elle est CACHÉE, seul le contact strict avec le bord supérieur (y <= 1.0 px) la déclenche.
        // - Quand elle est DÉJÀ VISIBLE, rester sur la barre la maintient ouverte, et elle se replie en douceur.
        let pointer_pos = ctx.input(|i| i.pointer.hover_pos().or_else(|| i.pointer.latest_pos()));
        let was_visible = self.bar_pinned || self.show_flyout_settings || Instant::now() < self.bar_reveal_until;

        let bar_w = 436.0_f32.min(screen_rect.width() - 24.0);
        let bar_h = 32.0_f32;
        let max_off = ((screen_rect.width() - bar_w) * 0.5 - 8.0).max(0.0);
        self.bar_x_offset = self.bar_x_offset.clamp(-max_off, max_off);
        let bar_x = (screen_rect.center().x - bar_w * 0.5 + self.bar_x_offset).round();
        let bar_hover_zone = Rect::from_min_size(Pos2::new(bar_x - 2.0, 0.0), Vec2::new(bar_w + 4.0, bar_h + 2.0));
        let flyout_zone = Rect::from_min_size(Pos2::new(bar_x, bar_h), Vec2::new(bar_w, 380.0));

        if let Some(pos) = pointer_pos {
            if pos.y <= 1.0 {
                self.bar_reveal_until = Instant::now() + Duration::from_millis(550);
            }
        }

        let hovering_bar = was_visible && pointer_pos.map(|p| bar_hover_zone.contains(p)).unwrap_or(false);
        let hovering_flyout = self.show_flyout_settings
            && pointer_pos.map(|p| flyout_zone.contains(p)).unwrap_or(false);
        let popup_open = ctx.memory(|m| m.any_popup_open());

        if hovering_bar || hovering_flyout || popup_open || self.show_flyout_settings {
            self.bar_reveal_until = Instant::now() + Duration::from_millis(220);
        }

        let bar_visible = self.bar_pinned || self.show_flyout_settings || Instant::now() < self.bar_reveal_until;
        let anim_t = ctx.animate_bool_with_time(Id::new("w11_rdp_bar_slide"), bar_visible, 0.18);
        if (anim_t > 0.0 && anim_t < 1.0)
            || (!self.bar_pinned && !self.show_flyout_settings && Instant::now() < self.bar_reveal_until)
        {
            ctx.request_repaint();
        }

        // Affichage du bureau distant
        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(Color32::BLACK))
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
                                painter.circle_filled(cp, 2.8, Color32::from_rgba_unmultiplied(255, 255, 255, 175));
                                painter.circle_stroke(cp, 3.3, Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(0, 0, 0, 200)));
                            }
                        }

                        let ui_blocking = (bar_visible && hovering_bar) || hovering_flyout || popup_open;
                        if !ui_blocking {
                            if let Some(ref sess) = self.session {
                                let shape = sess.remote_cursor_shape.load(Ordering::Relaxed);
                                ctx.set_cursor_icon(remote_cursor_to_egui(shape));
                            }
                            if self.show_flyout_settings && ctx.input(|i| i.pointer.any_pressed()) {
                                self.show_flyout_settings = false;
                            }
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
                        Align2::CENTER_CENTER,
                        tr(self.lang_en, "Connexion établie…", "Connected…"),
                        FontId::proportional(13.5),
                        W_SUBTEXT,
                    );
                }
            });

        // Barre RDP Windows 11 fidèle à l'Image 4
        if anim_t > 0.01 {
            let ease = 1.0 - (1.0 - anim_t).powi(3);
            let y_off = (-bar_h * (1.0 - ease)).round();
            let bar_rect = Rect::from_min_size(Pos2::new(bar_x, y_off), Vec2::new(bar_w, bar_h));

            let mut want_minimize = false;
            let mut want_toggle_fs = false;
            let mut want_disconnect = false;
            let mut cycle_mon: Option<u8> = None;

            egui::Area::new(Id::new("win11_rdp_capsule"))
                .order(egui::Order::Foreground)
                .fixed_pos(bar_rect.min)
                .show(ctx, |ui| {
                    let (rect, _) = ui.allocate_exact_size(Vec2::new(bar_w, bar_h), Sense::hover());
                    let p = ui.painter();

                    // Fond sombre mat #242424 + bordure fine #424242, coins inférieurs arrondis 8 px (Image 4)
                    p.rect(
                        rect,
                        Rounding {
                            nw: 0.0,
                            ne: 0.0,
                            sw: 8.0,
                            se: 8.0,
                        },
                        Color32::from_rgba_unmultiplied(36, 36, 36, 248),
                        Stroke::new(1.0_f32, Color32::from_rgb(68, 68, 68)),
                    );

                    // Infos session
                    let (hostname, rtt, fps, mbps, is_relay, mons) = if let Some(ref sess) = self.session {
                        let tel = &sess.sender.telemetry;
                        (
                            sess.remote_hostname.lock().unwrap().clone(),
                            tel.rtt_ms.load(Ordering::Relaxed),
                            sess.fps.load(Ordering::Relaxed),
                            tel.rx_kbps.load(Ordering::Relaxed) as f32 / 1000.0,
                            tel.is_relay.load(Ordering::Relaxed),
                            sess.monitors.lock().unwrap().clone(),
                        )
                    } else {
                        (String::new(), 0, 0, 0.0, false, Vec::new())
                    };

                    let en = self.lang_en;
                    // Groupe gauche : [Pin] [Sécurité+Signal fusionnés] [Écran?] [Réglages]
                    let btn_sz = Vec2::new(34.0, bar_h - 2.0);
                    let mut lx = rect.left() + 1.0;

                    // 1. Épingle (Pin) — épouse exactement le coin arrondi bas-gauche de la barre
                    let r_pin = Rect::from_min_size(Pos2::new(lx, rect.top() + 1.0), btn_sz);
                    if rdp_bar_icon_slot(
                        ui,
                        ctx,
                        &mut self.icons,
                        r_pin,
                        if self.bar_pinned { Lucide::PinOff } else { Lucide::Pin },
                        self.bar_pinned,
                        false,
                        true,
                        if self.bar_pinned {
                            tr(en, "Masquer automatiquement la barre", "Auto-hide connection bar")
                        } else {
                            tr(en, "Épingler la barre de connexion", "Pin connection bar")
                        },
                    ) {
                        self.bar_pinned = !self.bar_pinned;
                    }
                    lx += 34.0;

                    // 2. Sécurité + Qualité réseau fusionnés sur une seule icône informative
                    let r_sig = Rect::from_min_size(Pos2::new(lx, rect.top() + 1.0), btn_sz);
                    let mode_str = if is_relay {
                        tr(en, "Relais chiffré E2EE", "E2EE encrypted relay")
                    } else {
                        tr(en, "P2P Direct", "Direct P2P")
                    };
                    let (hook_ok, hook_hits, hook_swallowed, hook_diag, wf, fg_p, my_p, wnd_h) = viewer::hook_stats();
                    let hook_str = if hook_ok {
                        format!("{} ({hook_swallowed}/{hook_hits} · wnd={wnd_h} d={hook_diag} f={} p={fg_p}/{my_p})", tr(en, "Actif", "Active"), wf as u8)
                    } else {
                        format!("{} (wnd={wnd_h} d={hook_diag})", tr(en, "Secours WndProc", "Fallback WndProc"))
                    };
                    let sig_tip = if en {
                        format!("Noise_KK encryption + 2FA verified\n{mode_str} · {rtt} ms · {fps} FPS · {mbps:.1} Mbps\nKeyboard hook: {hook_str}")
                    } else {
                        format!("Chiffrement Noise_KK + 2FA vérifiée\n{mode_str} · {rtt} ms · {fps} FPS · {mbps:.1} Mbit/s\nHook clavier : {hook_str}")
                    };
                    let _ = rdp_bar_icon_slot(ui, ctx, &mut self.icons, r_sig, Lucide::Signal, false, false, false, &sig_tip);
                    lx += 34.0;

                    // 3. Changement rapide d'écran distant (si plusieurs écrans)
                    if mons.len() > 1 {
                        let r_mon = Rect::from_min_size(Pos2::new(lx, rect.top() + 1.0), btn_sz);
                        let cur_mon_tip = if cur_mon_sel == MON_ALL {
                            tr(en, "Affichage : Tous les écrans (cliquer pour Écran 1)", "Display: All monitors (click for Display 1)").to_string()
                        } else if en {
                            format!("Display: Monitor {} (click to switch)", cur_mon_sel + 1)
                        } else {
                            format!("Affichage : Écran {} (cliquer pour changer d'écran)", cur_mon_sel + 1)
                        };
                        if rdp_bar_icon_slot(ui, ctx, &mut self.icons, r_mon, Lucide::Monitor, false, false, false, &cur_mon_tip) {
                            let next = if cur_mon_sel == MON_ALL {
                                0
                            } else if (cur_mon_sel as usize + 1) < mons.len() {
                                cur_mon_sel + 1
                            } else {
                                MON_ALL
                            };
                            cycle_mon = Some(next);
                        }
                        lx += 34.0;
                    }

                    // 4. Bouton Réglages avancés
                    let r_set = Rect::from_min_size(Pos2::new(lx, rect.top() + 1.0), btn_sz);
                    if rdp_bar_icon_slot(
                        ui,
                        ctx,
                        &mut self.icons,
                        r_set,
                        Lucide::SlidersHorizontal,
                        self.show_flyout_settings,
                        false,
                        false,
                        tr(en, "Réglages d'affichage, couleur, presse-papiers et clavier", "Display, color, clipboard and keyboard settings"),
                    ) {
                        self.show_flyout_settings = !self.show_flyout_settings;
                    }
                    lx += 34.0;

                    // Zone centrale strictement entre les boutons gauche et droite :
                    // - Glisser horizontalement déplace la barre le long du bord haut sans quitter le plein écran.
                    // - Tirer vers le bas (>= 36 px) en plein écran restaure la fenêtre pile sous le curseur et la déplace !
                    let drag_rect = Rect::from_min_max(
                        Pos2::new(lx + 4.0, rect.top()),
                        Pos2::new(rect.right() - 114.0, rect.bottom()),
                    );
                    let drag_resp = ui.interact(drag_rect, Id::new("rdp_bar_drag"), Sense::drag());
                    if drag_resp.drag_started() {
                        self.bar_drag_accum = Vec2::ZERO;
                    }
                    if drag_resp.dragged() {
                        let d = drag_resp.drag_delta();
                        self.bar_drag_accum += d;
                        if self.is_fullscreen {
                            if self.bar_drag_accum.y >= 36.0 {
                                // Décroche la fenêtre du plein écran exactement sous le curseur courant
                                // (y compris sur un écran secondaire à coordonnées négatives, ex. portrait à gauche !).
                                let win_w = (screen_rect.width() * 0.85).clamp(660.0, 1280.0);
                                let win_h = (screen_rect.height() * 0.72).clamp(460.0, 760.0);
                                let (new_x, new_y) = if let Some((cx, cy)) = viewer::cursor_screen_pos_px() {
                                    let ppp = ctx.pixels_per_point().max(1.0);
                                    (cx as f32 / ppp - win_w * 0.5, cy as f32 / ppp - 18.0)
                                } else {
                                    let outer_origin = ctx.input(|i| i.viewport().outer_rect.map(|r| r.min).unwrap_or(Pos2::ZERO));
                                    let cur = pointer_pos.unwrap_or(drag_rect.center());
                                    (outer_origin.x + cur.x - win_w * 0.5, outer_origin.y + cur.y - 18.0)
                                };
                                self.bar_x_offset = 0.0;
                                self.bar_drag_accum = Vec2::ZERO;
                                self.set_fullscreen_mode(ctx, false);
                                ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(Vec2::new(win_w, win_h)));
                                ctx.send_viewport_cmd(egui::ViewportCommand::OuterPosition(Pos2::new(new_x, new_y)));
                                ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
                            } else {
                                self.bar_x_offset += d.x;
                            }
                        } else if self.bar_drag_accum.length() > 4.0 {
                            ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
                        }
                    }

                    // Nom du poste distant parfaitement centré dans la zone libre
                    ui.painter().text(
                        drag_rect.center(),
                        Align2::CENTER_CENTER,
                        &hostname,
                        FontId::proportional(12.5),
                        Color32::from_rgb(238, 238, 238),
                    );

                    // Groupe droite : [—] [❐] [✕]
                    let r_close = Rect::from_min_size(Pos2::new(rect.right() - 38.0, rect.top() + 1.0), Vec2::new(37.0, bar_h - 2.0));
                    if rdp_bar_icon_slot(ui, ctx, &mut self.icons, r_close, Lucide::X, false, true, false, tr(en, "Déconnecter la session", "Disconnect session")) {
                        want_disconnect = true;
                    }

                    let r_rest = Rect::from_min_size(Pos2::new(rect.right() - 74.0, rect.top() + 1.0), Vec2::new(36.0, bar_h - 2.0));
                    let fs_icon = if self.is_fullscreen { Lucide::RestoreWin } else { Lucide::Maximize2 };
                    if rdp_bar_icon_slot(
                        ui,
                        ctx,
                        &mut self.icons,
                        r_rest,
                        fs_icon,
                        false,
                        false,
                        false,
                        tr(en, "Basculer plein écran / fenêtre (Ctrl+Alt+Pause ou Ctrl+Alt+F11)", "Toggle fullscreen / window (Ctrl+Alt+Pause or Ctrl+Alt+F11)"),
                    ) {
                        want_toggle_fs = true;
                    }

                    let r_min = Rect::from_min_size(Pos2::new(rect.right() - 110.0, rect.top() + 1.0), Vec2::new(36.0, bar_h - 2.0));
                    if rdp_bar_icon_slot(ui, ctx, &mut self.icons, r_min, Lucide::Minus, false, false, false, tr(en, "Réduire", "Minimize")) {
                        want_minimize = true;
                    }
                });

            if let Some(next_mon) = cycle_mon {
                if let Some(ref sess) = self.session {
                    let _ = sess.sender.send_ctrl(vec![SELECT_MONITOR, next_mon]);
                }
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
                return;
            }
        }

        // Panneau flottant des réglages avancés sous la barre RDP (quand on clique sur l'icône Réglages)
        let fly_t = ctx.animate_bool_with_time(Id::new("rdp_flyout_anim"), self.show_flyout_settings && bar_visible, 0.14);
        if fly_t > 0.01 {
            let fly_w = 360.0_f32.min(screen_rect.width() - 24.0);
            let fly_x = (bar_x + (bar_w - fly_w) * 0.5).clamp(12.0, (screen_rect.width() - fly_w - 12.0).max(12.0));
            let fly_y = bar_h + 6.0 - (1.0 - fly_t) * 10.0;
            let mut q_changed = false;

            egui::Area::new(Id::new("win11_rdp_flyout"))
                .order(egui::Order::Foreground)
                .fixed_pos(Pos2::new(fly_x, fly_y))
                .show(ctx, |ui| {
                    egui::Frame::none()
                        .fill(Color32::from_rgba_unmultiplied(36, 36, 36, 250))
                        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(66, 66, 66)))
                        .rounding(Rounding::same(8.0))
                        .inner_margin(Margin::same(14.0))
                        .show(ui, |ui| {
                            let en = self.lang_en;
                            let inner_w = fly_w - 28.0;
                            ui.set_width(inner_w);
                            ui.spacing_mut().item_spacing.y = 8.0;

                            // Écrans distants (grille pleine largeur uniforme)
                            if let Some(ref sess) = self.session {
                                let mons = sess.monitors.lock().unwrap().clone();
                                if !mons.is_empty() {
                                    ui.label(RichText::new(tr(en, "Écran distant", "Remote display")).size(11.5).color(W_SUBTEXT));
                                    let total_btns = mons.len() + usize::from(mons.len() > 1);
                                    let bw = (inner_w - 6.0 * (total_btns.saturating_sub(1) as f32)) / total_btns.max(1) as f32;
                                    ui.horizontal(|ui| {
                                        ui.spacing_mut().item_spacing.x = 6.0;
                                        for m in &mons {
                                            let mlbl = if en { format!("Display {}", m.id + 1) } else { format!("Écran {}", m.id + 1) };
                                            if pill_chip_fixed(ui, &mlbl, cur_mon_sel == m.id, bw)
                                                .on_hover_text(m.detail_label_tr(en))
                                                .clicked()
                                            {
                                                let _ = sess.sender.send_ctrl(vec![SELECT_MONITOR, m.id]);
                                            }
                                        }
                                        if mons.len() > 1
                                            && pill_chip_fixed(ui, tr(en, "Tous", "All"), cur_mon_sel == MON_ALL, bw).clicked()
                                        {
                                            let _ = sess.sender.send_ctrl(vec![SELECT_MONITOR, MON_ALL]);
                                        }
                                    });
                                }
                            }

                            // Compression (4 boutons égaux pleine largeur)
                            ui.label(RichText::new("Compression").size(11.5).color(W_SUBTEXT));
                            let w4 = (inner_w - 18.0) / 4.0;
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                for m in [CodecMode::Hybrid, CodecMode::Dct444, CodecMode::Dct420, CodecMode::Lossless] {
                                    if pill_chip_fixed(ui, m.short_label_tr(en), self.qparams.codec == m, w4)
                                        .on_hover_text(m.label_tr(en))
                                        .clicked()
                                    {
                                        self.qparams.codec = m;
                                        q_changed = true;
                                    }
                                }
                            });

                            // Profondeur couleur (4 boutons égaux pleine largeur)
                            ui.label(RichText::new(tr(en, "Profondeur couleur", "Color depth")).size(11.5).color(W_SUBTEXT));
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                for d in [BitDepth::Bpc8, BitDepth::Bpc10, BitDepth::Bpc12, BitDepth::Fast16] {
                                    if pill_chip_fixed(ui, d.short_label(), self.qparams.depth == d, w4)
                                        .on_hover_text(d.label_tr(en))
                                        .clicked()
                                    {
                                        self.qparams.depth = d;
                                        q_changed = true;
                                    }
                                }
                            });

                            if self.qparams.codec != CodecMode::Lossless {
                                ui.horizontal(|ui| {
                                    ui.label(RichText::new(tr(en, "Qualité", "Quality")).size(11.5).color(W_SUBTEXT));
                                    ui.spacing_mut().slider_width = (inner_w - 118.0).max(120.0);
                                    let mut qv = self.qparams.quality as f32;
                                    if ui.add(egui::Slider::new(&mut qv, 35.0..=100.0).fixed_decimals(0).suffix(" %")).changed() {
                                        self.qparams.quality = qv.round() as u8;
                                        q_changed = true;
                                    }
                                });
                            }

                            // Mise à l'échelle (3 boutons égaux pleine largeur)
                            ui.label(RichText::new(tr(en, "Mise à l'échelle", "Scaling")).size(11.5).color(W_SUBTEXT));
                            let w3 = (inner_w - 12.0) / 3.0;
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                for sm in [ScaleMode::Fit, ScaleMode::Native1To1, ScaleMode::Fill] {
                                    if pill_chip_fixed(ui, sm.label_tr(en), self.scale_mode == sm, w3).clicked() {
                                        self.scale_mode = sm;
                                    }
                                }
                            });

                            ui.separator();

                            let mut kb_changed = false;
                            compact_toggle_line(ui, tr(en, "Rediriger tous les raccourcis (Win, Alt+Tab…)", "Capture system shortcuts (Win, Alt+Tab…)"), &mut self.capture_sys_keys, &mut kb_changed);
                            if kb_changed {
                                let snd = self.session.as_ref().map(|s| s.sender.clone());
                                viewer::set_session_keyboard(true, self.capture_sys_keys, snd);
                                self.persist_conf();
                            }

                            let mut cur_changed = false;
                            compact_toggle_line(ui, tr(en, "Afficher le repère curseur distant", "Show remote cursor dot"), &mut self.show_remote_cursor, &mut cur_changed);
                            if cur_changed {
                                self.persist_conf();
                            }

                            let mut clip_changed = false;
                            compact_toggle_line(ui, tr(en, "Presse-papiers partagé (texte, images, fichiers)", "Shared clipboard (text, images, files)"), &mut self.clipboard_sync, &mut clip_changed);
                            if clip_changed {
                                if let Some(ref sess) = self.session {
                                    sess.clipboard_enabled.store(self.clipboard_sync, Ordering::Relaxed);
                                }
                                self.persist_conf();
                            }

                            // 2 boutons d'actions système égaux pleine largeur
                            let w2 = (inner_w - 6.0) / 2.0;
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 6.0;
                                if pill_chip_fixed(ui, tr(en, "Touche Windows", "Windows Key"), false, w2).clicked() {
                                    if let Some(ref sess) = self.session {
                                        viewer::send_win_key(&sess.sender);
                                    }
                                }
                                if pill_chip_fixed(ui, tr(en, "Bureau distant (Win+D)", "Show Desktop (Win+D)"), false, w2).clicked() {
                                    if let Some(ref sess) = self.session {
                                        viewer::send_show_desktop(&sess.sender);
                                    }
                                }
                            });
                        });
                });

            if q_changed {
                self.sync_live_quality();
            }
        }

        // Sélecteur visuel Alt+Tab distant style Windows 11 (grille de tuiles)
        let osd_snap = self
            .session
            .as_ref()
            .and_then(|s| s.alttab_osd.lock().ok().and_then(|g| g.clone()));
        if let Some((sel_idx, titles)) = osd_snap {
            fn sanitize_win_title(raw: &str) -> String {
                let mut out = String::with_capacity(raw.len());
                for ch in raw.chars() {
                    match ch {
                        '\u{2014}' | '\u{2013}' | '\u{2212}' => out.push('-'),
                        '\u{2018}' | '\u{2019}' => out.push('\''),
                        '\u{201C}' | '\u{201D}' => out.push('"'),
                        '\u{2026}' => out.push_str("..."),
                        '\u{2022}' | '\u{00B7}' => out.push('-'),
                        '\u{00A0}' | '\t' | '\r' | '\n' => out.push(' '),
                        '\u{200B}'..='\u{200F}' | '\u{FEFF}' => {}
                        c if c.is_control() => {}
                        // Garde ASCII + Latin-1 / Latin Extended (accents FR/EU) ; filtre les emojis non supportés par la police egui
                        c if (c as u32) <= 0x024F => out.push(c),
                        _ => {}
                    }
                }
                out.split_whitespace().collect::<Vec<_>>().join(" ")
            }
            egui::Area::new(Id::new("remdx_alttab_osd"))
                .order(egui::Order::Foreground)
                .interactable(false)
                .anchor(Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    egui::Frame::none()
                        .fill(Color32::from_rgba_unmultiplied(30, 30, 30, 242))
                        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(68, 68, 68)))
                        .rounding(Rounding::same(12.0))
                        .shadow(egui::Shadow {
                            offset: Vec2::new(0.0, 12.0),
                            blur: 28.0,
                            spread: 0.0,
                            color: Color32::from_black_alpha(150),
                        })
                        .inner_margin(Margin::symmetric(16.0, 14.0))
                        .show(ui, |ui| {
                            let cols = titles.len().clamp(1, 4);
                            let tile_w = 188.0_f32;
                            let tile_h = 88.0_f32;
                            let gap = 10.0_f32;
                            for (row_idx, chunk) in titles.chunks(cols).enumerate() {
                                if row_idx > 0 {
                                    ui.add_space(gap);
                                }
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = gap;
                                    for (j, raw_t) in chunk.iter().enumerate() {
                                        let i = row_idx * cols + j;
                                        let is_sel = i == sel_idx;
                                        let clean = sanitize_win_title(raw_t);
                                        let display_title = if clean.is_empty() {
                                            raw_t.trim().to_string()
                                        } else {
                                            clean
                                        };
                                        let (app_name, doc_title) = match display_title.rsplit_once(" - ") {
                                            Some((doc, app)) if !app.is_empty() && !doc.is_empty() => (app, Some(doc)),
                                            _ => (display_title.as_str(), None),
                                        };
                                        let bg = if is_sel {
                                            Color32::from_rgba_unmultiplied(52, 58, 66, 250)
                                        } else {
                                            Color32::from_rgba_unmultiplied(40, 40, 40, 235)
                                        };
                                        let border = if is_sel {
                                            Stroke::new(2.0_f32, W_ACCENT)
                                        } else {
                                            Stroke::new(1.0_f32, Color32::from_rgb(58, 58, 58))
                                        };
                                        egui::Frame::none()
                                            .fill(bg)
                                            .stroke(border)
                                            .rounding(Rounding::same(8.0))
                                            .inner_margin(Margin::symmetric(10.0, 8.0))
                                            .show(ui, |ui| {
                                                ui.set_min_size(Vec2::new(tile_w, tile_h));
                                                ui.set_max_size(Vec2::new(tile_w, tile_h));
                                                ui.vertical(|ui| {
                                                    ui.horizontal(|ui| {
                                                        let mon_tex = self.icons.get(ctx, Lucide::Monitor);
                                                        ui.add(
                                                            egui::Image::new(&mon_tex)
                                                                .fit_to_exact_size(Vec2::splat(13.0))
                                                                .tint(if is_sel { W_ACCENT } else { W_SUBTEXT }),
                                                        );
                                                        ui.add_space(2.0);
                                                        ui.add(
                                                            egui::Label::new(
                                                                RichText::new(app_name)
                                                                    .size(12.0)
                                                                    .strong()
                                                                    .color(if is_sel { W_TEXT } else { Color32::from_rgb(220, 220, 220) }),
                                                            )
                                                            .truncate(),
                                                        );
                                                    });
                                                    ui.add_space(6.0);
                                                    let sub = doc_title.unwrap_or(app_name);
                                                    ui.add(
                                                        egui::Label::new(
                                                            RichText::new(sub)
                                                                .size(11.0)
                                                                .color(if is_sel { Color32::from_rgb(210, 225, 240) } else { W_SUBTEXT }),
                                                        )
                                                        .wrap(),
                                                    );
                                                });
                                            });
                                    }
                                });
                            }
                        });
                });
        }

        // HUD développeur permanent en bas à gauche (non-cliquable, ne gêne jamais le clavier/souris)
        if self.dev_hud {
            let (rtt, fps, mbps, is_relay) = if let Some(ref sess) = self.session {
                let tel = &sess.sender.telemetry;
                (
                    tel.rtt_ms.load(Ordering::Relaxed),
                    sess.fps.load(Ordering::Relaxed),
                    tel.rx_kbps.load(Ordering::Relaxed) as f32 / 1000.0,
                    tel.is_relay.load(Ordering::Relaxed),
                )
            } else {
                (0, 0, 0.0, false)
            };
            let (hook_ok, hook_hits, hook_swallowed, hook_diag, wf, fg_p, my_p, wnd_h) = viewer::hook_stats();
            let evs = viewer::recent_debug_events();
            egui::Area::new(Id::new("remdx_dev_hud"))
                .order(egui::Order::Foreground)
                .interactable(false)
                .anchor(Align2::LEFT_BOTTOM, Vec2::new(12.0, -12.0))
                .show(ctx, |ui| {
                    egui::Frame::none()
                        .fill(Color32::from_rgba_unmultiplied(16, 16, 16, 210))
                        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(60, 60, 60)))
                        .rounding(Rounding::same(6.0))
                        .inner_margin(Margin::symmetric(10.0, 8.0))
                        .show(ui, |ui| {
                            let mode = if is_relay { "RELAY" } else { "P2P" };
                            ui.label(
                                RichText::new(format!("{mode} · {rtt}ms · {fps} FPS · {mbps:.1} Mbps · FS={}", self.is_fullscreen as u8))
                                    .font(FontId::monospace(11.0))
                                    .color(W_ACCENT),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "Hook={} · sw={hook_swallowed}/{hook_hits} · wnd={wnd_h} · d={hook_diag} · f={} · p={fg_p}/{my_p}",
                                    hook_ok as u8, wf as u8
                                ))
                                .font(FontId::monospace(11.0))
                                .color(W_TEXT),
                            );
                            for line in evs {
                                ui.label(RichText::new(line).font(FontId::monospace(10.0)).color(W_SUBTEXT));
                            }
                        });
                });
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn rdp_bar_icon_slot(
    ui: &mut Ui,
    ctx: &egui::Context,
    icons: &mut IconCache,
    rect: Rect,
    icon: Lucide,
    active: bool,
    close_danger: bool,
    round_bottom_left: bool,
    tooltip: &str,
) -> bool {
    let id = ui.make_persistent_id(("rdp_slot", icon as u8, rect.left() as i32));
    let resp = ui.interact(rect, id, Sense::click());
    let hover_t = ctx.animate_bool_with_time(id.with("hov"), resp.hovered() || active, 0.10);

    if hover_t > 0.01 {
        let col = if close_danger && resp.hovered() {
            W_CLOSE_RED.gamma_multiply(hover_t)
        } else if active {
            // Fond gris discret (fini le gros bloc bleu criard !)
            Color32::from_rgba_unmultiplied(255, 255, 255, (28.0 * hover_t) as u8)
        } else {
            Color32::from_rgba_unmultiplied(255, 255, 255, (20.0 * hover_t) as u8)
        };
        let r = if close_danger {
            Rounding { nw: 0.0, ne: 0.0, sw: 0.0, se: 7.0 }
        } else if round_bottom_left {
            Rounding { nw: 0.0, ne: 0.0, sw: 7.0, se: 0.0 }
        } else {
            Rounding::same(0.0)
        };
        ui.painter().rect_filled(rect, r, col);
    }

    let fg = if active {
        W_ACCENT
    } else {
        Color32::from_rgb(240, 240, 240)
    };
    let tex = icons.get(ctx, icon);
    let ic_rect = Rect::from_center_size(rect.center(), Vec2::splat(14.5));
    ui.painter()
        .image(tex.id(), ic_rect, Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)), fg);

    let clicked = resp.clicked();
    let _ = resp.on_hover_text(tooltip);
    clicked
}

// ======================= COQUE WINDOWS 11 SETTINGS / POWERTOYS =======================

impl RdxApp {
    fn render_settings_shell(&mut self, ctx: &egui::Context) {
        if self.host_handle.is_some() {
            ctx.request_repaint_after(Duration::from_millis(40)); // animation pulsation fluide
        }

        // Rail latéral gauche fixe (212 px) façon PowerToys / Windows 11 Settings
        egui::SidePanel::left("win11_nav_rail")
            .resizable(false)
            .exact_width(212.0)
            .frame(
                egui::Frame::none()
                    .fill(W_SIDEBAR)
                    .inner_margin(Margin::symmetric(10.0, 14.0))
                    .stroke(Stroke::new(1.0_f32, Color32::from_rgb(42, 42, 42))),
            )
            .show(ctx, |ui| {
                // Pas de doublon logo/titre RDX (déjà présents dans la barre de titre Windows au-dessus)
                ui.add_space(4.0);

                let en = self.lang_en;
                let items = [
                    (NavPage::Control, Lucide::ArrowUpRight, tr(en, "Contrôler", "Control")),
                    (NavPage::Host, Lucide::Monitor, tr(en, "Ce poste", "This PC")),
                    (NavPage::Display, Lucide::Layers, tr(en, "Image & Couleur", "Display & Color")),
                    (NavPage::ClipboardNet, Lucide::SlidersHorizontal, tr(en, "Paramètres", "Settings")),
                ];

                let mut active_center_y: Option<f32> = None;
                let mut rail_left_x = 0.0_f32;

                for (nav_p, ic, title) in items {
                    let is_active = self.page == nav_p;
                    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 36.0), Sense::click());
                    rail_left_x = rect.left();
                    if is_active {
                        active_center_y = Some(rect.center().y);
                    }
                    let hov_t = ctx.animate_bool_with_time(Id::new(("nav_hov", nav_p as u8)), resp.hovered() || is_active, 0.12);
                    if hov_t > 0.01 {
                        let alpha = if is_active { 255 } else { (hov_t * 170.0) as u8 };
                        ui.painter().rect_filled(
                            rect,
                            Rounding::same(5.0),
                            Color32::from_rgba_unmultiplied(45, 45, 45, alpha),
                        );
                    }
                    let fg = if is_active { W_TEXT } else { W_SUBTEXT };
                    let tex = self.icons.get(ctx, ic);
                    let ic_rect = Rect::from_center_size(Pos2::new(rect.left() + 20.0, rect.center().y), Vec2::splat(15.5));
                    ui.painter()
                        .image(tex.id(), ic_rect, Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)), fg);
                    ui.painter().text(
                        Pos2::new(rect.left() + 38.0, rect.center().y),
                        Align2::LEFT_CENTER,
                        title,
                        FontId::proportional(13.0),
                        fg,
                    );

                    // Point vert discret sur "Ce poste" si le partage tourne en arrière-plan
                    if nav_p == NavPage::Host && self.host_handle.is_some() {
                        let t = ctx.input(|i| i.time) as f32;
                        let pulse = 0.65 + 0.35 * (t * 2.6).sin().abs();
                        ui.painter().circle_filled(
                            Pos2::new(rect.right() - 12.0, rect.center().y),
                            3.5,
                            W_OK.gamma_multiply(pulse),
                        );
                    }

                    if resp.clicked() {
                        self.set_page(nav_p);
                    }
                    ui.add_space(2.0);
                }

                // Pied du rail : badge d'état discret + version + petit bouton MAJ à côté
                {
                    let en = self.lang_en;
                    let upd = crate::update::STATE.lock().map(|s| s.clone()).unwrap_or_default();
                    ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(format!("RemDX v{}", crate::update::VERSION)).size(11.0).color(W_SUBTEXT));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                match upd {
                                    crate::update::UpdState::Available(rel) => {
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new(format!("v{}", rel.version)).size(10.5).color(Color32::BLACK),
                                                )
                                                .fill(W_ACCENT)
                                                .min_size(Vec2::new(42.0, 20.0)),
                                            )
                                            .on_hover_text(tr(
                                                en,
                                                "Installer la mise à jour depuis GitHub",
                                                "Install update from GitHub",
                                            ))
                                            .clicked()
                                        {
                                            crate::update::start_install(rel, ctx.clone());
                                        }
                                    }
                                    crate::update::UpdState::Checking => {
                                        let (br, r) = ui.allocate_exact_size(Vec2::splat(20.0), Sense::hover());
                                        let tex = self.icons.get(ctx, Lucide::RefreshCw);
                                        ui.painter().image(
                                            tex.id(),
                                            Rect::from_center_size(br.center(), Vec2::splat(13.0)),
                                            Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                                            W_ACCENT,
                                        );
                                        r.on_hover_text(tr(en, "Vérification en cours…", "Checking for updates…"));
                                    }
                                    crate::update::UpdState::Installing => {
                                        ui.label(RichText::new(tr(en, "MAJ…", "Updating…")).size(10.5).color(W_ACCENT));
                                    }
                                    crate::update::UpdState::UpToDate => {
                                        let (br, r) = ui.allocate_exact_size(Vec2::splat(20.0), Sense::click());
                                        if r.hovered() {
                                            ui.painter().rect_filled(br, Rounding::same(4.0), W_CARD_HOVER);
                                        }
                                        let tex = self.icons.get(ctx, Lucide::Check);
                                        ui.painter().image(
                                            tex.id(),
                                            Rect::from_center_size(br.center(), Vec2::splat(13.0)),
                                            Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                                            W_OK,
                                        );
                                        if r.on_hover_text(tr(en, "À jour — cliquer pour revérifier", "Up to date — click to recheck")).clicked() {
                                            crate::update::check_now(ctx.clone());
                                        }
                                    }
                                    crate::update::UpdState::Failed(e) => {
                                        let r = ui
                                            .add(egui::Button::new(RichText::new("!").size(10.5).color(W_CLOSE_RED)).min_size(Vec2::new(22.0, 20.0)))
                                            .on_hover_text(e);
                                        if r.clicked() {
                                            crate::update::check_now(ctx.clone());
                                        }
                                    }
                                    crate::update::UpdState::Idle => {
                                        let (br, r) = ui.allocate_exact_size(Vec2::splat(20.0), Sense::click());
                                        if r.hovered() {
                                            ui.painter().rect_filled(br, Rounding::same(4.0), W_CARD_HOVER);
                                        }
                                        let tex = self.icons.get(ctx, Lucide::RefreshCw);
                                        ui.painter().image(
                                            tex.id(),
                                            Rect::from_center_size(br.center(), Vec2::splat(13.0)),
                                            Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                                            W_SUBTEXT,
                                        );
                                        if r.on_hover_text(tr(en, "Vérifier les mises à jour", "Check for updates")).clicked() {
                                            crate::update::check_now(ctx.clone());
                                        }
                                    }
                                }
                            });
                        });
                        ui.add_space(4.0);
                        // Badge d'état discret (Portable vs Mode avancé Service/Admin)
                        let (badge_txt, badge_col) = if self.service_installed || crate::update::is_elevated() {
                            (tr(en, "Mode avancé · Service", "Advanced · Service"), W_OK)
                        } else {
                            (tr(en, "Mode portable", "Portable mode"), W_SUBTEXT)
                        };
                        egui::Frame::none()
                            .fill(Color32::from_rgb(38, 38, 38))
                            .stroke(Stroke::new(1.0_f32, Color32::from_rgb(52, 52, 52)))
                            .rounding(Rounding::same(4.0))
                            .inner_margin(Margin::symmetric(8.0, 3.0))
                            .show(ui, |ui| {
                                ui.label(RichText::new(badge_txt).size(10.5).color(badge_col));
                            });
                    });
                }

                // Barre verticale cyan Windows 11 (#4CC2FF) qui glisse fluidement entre les sections !
                if let Some(target_y) = active_center_y {
                    let anim_y = ctx.animate_value_with_time(Id::new("win11_nav_pill_y"), target_y, 0.16);
                    let pill = Rect::from_center_size(Pos2::new(rail_left_x + 2.0, anim_y), Vec2::new(3.0, 16.0));
                    ui.painter().rect_filled(pill, Rounding::same(2.0), W_ACCENT);
                }
            });

        // Zone principale de contenu (glissement directionnel subtil façon WinUI 3, sans fondu)
        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(W_BG).inner_margin(Margin::symmetric(26.0, 20.0)))
            .show(ctx, |ui| {
                let en = self.lang_en;
                let page_title = match self.page {
                    NavPage::Control => tr(en, "Contrôler un poste", "Control a PC"),
                    NavPage::Host => tr(en, "Ce poste", "This PC"),
                    NavPage::Display => tr(en, "Image & Couleur", "Display & Color"),
                    NavPage::ClipboardNet => tr(en, "Paramètres", "Settings"),
                };
                ui.label(RichText::new(page_title).size(22.0).strong().color(W_TEXT));
                ui.add_space(12.0);

                let elapsed = self.page_enter_at.elapsed().as_secs_f32();
                let t = (elapsed / 0.17).clamp(0.0, 1.0);
                if t < 1.0 {
                    ctx.request_repaint();
                }
                let ease = 1.0 - (1.0 - t).powi(3);
                let slide_px = (1.0 - ease) * 14.0 * self.page_dir.max(0.0)
                    + (1.0 - ease) * 10.0 * (self.page_dir < 0.0) as i32 as f32;

                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let content_w = (ui.available_width() - 4.0).max(320.0);
                        ui.set_max_width(content_w);
                        if slide_px > 0.2 {
                            ui.add_space(slide_px);
                        }
                        if ease < 0.999 {
                            ui.multiply_opacity(ease);
                        }
                        match self.page {
                            NavPage::Control => self.page_control(ctx, ui),
                            NavPage::Host => self.page_host(ctx, ui),
                            NavPage::Display => self.page_display(ctx, ui),
                            NavPage::ClipboardNet => self.page_clipboard_net(ctx, ui),
                        }
                    });
            });
    }

    fn page_control(&mut self, ctx: &egui::Context, ui: &mut Ui) {
        let en = self.lang_en;
        let busy = self.connect_job.is_some();

        // Sélecteur rapide de postes distants enregistrés (si au moins 1 enregistré)
        if !self.saved_remotes.is_empty() {
            let remotes_snap = self.saved_remotes.clone();
            let cur_name = remotes_snap
                .iter()
                .find(|r| r.key == self.remote_key_input.trim())
                .map(|r| r.name.clone())
                .unwrap_or_else(|| tr(en, "Poste personnalisé…", "Custom PC…").into());
            let mut pick_key: Option<String> = None;
            let mut del_key: Option<String> = None;
            let mut start_rename = false;
            let mut save_rename = false;
            let can_edit = remotes_snap.iter().any(|r| r.key == self.remote_key_input.trim());
            let is_renaming = self.renaming_remote && can_edit;

            settings_row(
                ui,
                ctx,
                &mut self.icons,
                "ctrl_saved_list",
                Lucide::Layers,
                tr(en, "Postes distants enregistrés", "Saved remote PCs"),
                tr(en, "Sélectionne, renomme ou retire un poste enregistré", "Select, rename, or remove a saved PC"),
                if can_edit { 290.0 } else { 196.0 },
                |ui, icons, r| {
                    if is_renaming {
                        let ok_w = 68.0;
                        let nr = Rect::from_min_size(Pos2::new(r.left(), r.center().y - 15.0), Vec2::new(r.width() - ok_w - 6.0, 30.0));
                        let okr = Rect::from_min_size(Pos2::new(r.right() - ok_w, r.center().y - 15.0), Vec2::new(ok_w, 30.0));
                        ui.put(
                            nr,
                            egui::TextEdit::singleline(&mut self.rename_remote_buf)
                                .font(FontId::proportional(12.2))
                                .margin(Margin::symmetric(8.0, 6.0)),
                        );
                        if win11_accent_btn_rect(ui, ctx, okr, "OK", !self.rename_remote_buf.trim().is_empty()) {
                            save_rename = true;
                        }
                    } else {
                        let dd_w = if can_edit { r.width() - 116.0 } else { r.width() };
                        let dr = Rect::from_min_size(Pos2::new(r.left(), r.center().y - 15.0), Vec2::new(dd_w, 30.0));
                        win11_dropdown_rect(ui, ctx, icons, "saved_rem_dd", dr, &cur_name, |ui| {
                            for rem in &remotes_snap {
                                let lbl = format!("{}  ({})", rem.name, short_hex(&rem.key));
                                if ui.selectable_label(rem.key == self.remote_key_input.trim(), lbl).clicked() {
                                    pick_key = Some(rem.key.clone());
                                    ui.memory_mut(|m| m.close_popup());
                                }
                            }
                        });
                        if can_edit {
                            let ren_r = Rect::from_min_size(Pos2::new(dr.right() + 6.0, r.center().y - 15.0), Vec2::new(72.0, 30.0));
                            if win11_neutral_btn_rect(ui, ctx, icons, ren_r, None, tr(en, "Renommer", "Rename")) {
                                start_rename = true;
                            }
                            let xr = Rect::from_min_size(Pos2::new(r.right() - 32.0, r.center().y - 15.0), Vec2::new(32.0, 30.0));
                            if win11_neutral_btn_rect(ui, ctx, icons, xr, Some(Lucide::X), "") {
                                del_key = Some(self.remote_key_input.trim().to_string());
                            }
                        }
                    }
                },
            );
            if start_rename {
                self.rename_remote_buf = cur_name;
                self.renaming_remote = true;
            }
            if save_rename {
                let new_n = self.rename_remote_buf.trim().to_string();
                if let Some(rem) = self.saved_remotes.iter_mut().find(|r| r.key == self.remote_key_input.trim()) {
                    rem.name = new_n;
                }
                self.renaming_remote = false;
                self.persist_conf();
            }
            if let Some(k) = pick_key {
                self.remote_key_input = k;
                self.renaming_remote = false;
                self.persist_conf();
            }
            if let Some(k) = del_key {
                self.saved_remotes.retain(|r| r.key != k);
                self.renaming_remote = false;
                self.persist_conf();
            }
            ui.add_space(3.0);
        }

        let key_badge = config::parse_key32(&self.remote_key_input).ok().map(|k| {
            format!(
                "{} · {}…{}",
                tr(en, "Clé valide", "Valid key"),
                hex::encode(&k[..2]).to_uppercase(),
                hex::encode(&k[30..]).to_uppercase()
            )
        });

        let mut pasted = None;
        settings_input_card(
            ui,
            ctx,
            &mut self.icons,
            "ctrl_remote_key",
            Lucide::Monitor,
            tr(en, "Clé publique du poste distant", "Remote PC public key"),
            key_badge.as_deref(),
            &mut self.remote_key_input,
            tr(en, "Clé publique du poste distant (64 caractères)", "Remote PC public key (64 chars)"),
            !busy,
            Lucide::ClipboardPaste,
            tr(en, "Coller", "Paste"),
            || {
                if let Ok(c) = clipboard::get_text_direct() {
                    pasted = Some(c.trim().to_string());
                }
            },
        );
        if let Some(v) = pasted {
            self.remote_key_input = v;
            self.persist_conf();
        }

        // Si la clé est valide et pas encore enregistrée dans le carnet, propose de l'enregistrer en 1 clic
        let cur_k = self.remote_key_input.trim().to_string();
        if config::parse_key32(&cur_k).is_ok() && !self.saved_remotes.iter().any(|r| r.key == cur_k) {
            ui.add_space(3.0);
            let mut save_now = false;
            settings_row(
                ui,
                ctx,
                &mut self.icons,
                "ctrl_save_remote",
                Lucide::Check,
                tr(en, "Enregistrer ce poste dans le carnet", "Save this PC"),
                tr(en, "Donne un nom pour le retrouver en un clic", "Give it a name for 1-click access"),
                238.0,
                |ui, icons, r| {
                    let btn_w = 96.0;
                    let nr = Rect::from_min_size(Pos2::new(r.left(), r.center().y - 15.0), Vec2::new(r.width() - btn_w - 6.0, 30.0));
                    let br = Rect::from_min_size(Pos2::new(r.right() - btn_w, r.center().y - 15.0), Vec2::new(btn_w, 30.0));
                    ui.put(
                        nr,
                        egui::TextEdit::singleline(&mut self.new_remote_name)
                            .font(FontId::proportional(12.2))
                            .hint_text(RichText::new(tr(en, "Nom (ex. PC École)", "Name (e.g. School PC)")).color(W_DIM))
                            .margin(Margin::symmetric(8.0, 6.0)),
                    );
                    if win11_neutral_btn_rect(ui, ctx, icons, br, Some(Lucide::Check), tr(en, "Enregistrer", "Save")) {
                        save_now = true;
                    }
                },
            );
            if save_now {
                let name = if self.new_remote_name.trim().is_empty() {
                    format!("{} {}", tr(en, "Poste", "PC"), self.saved_remotes.len() + 1)
                } else {
                    self.new_remote_name.trim().to_string()
                };
                self.saved_remotes.push(AuthorizedPeer { name, key: cur_k });
                self.new_remote_name.clear();
                self.persist_conf();
            }
        }

        ui.add_space(3.0);

        // Ligne Code 2FA + Bouton "Se connecter" style WinUI 3 ("Add device")
        let can_connect = !busy
            && config::parse_key32(&self.remote_key_input).is_ok()
            && self.totp_input.chars().filter(|c| c.is_ascii_digit()).count() == 6;
        let mut launch_now = false;

        settings_row(
            ui,
            ctx,
            &mut self.icons,
            "ctrl_totp_row",
            Lucide::ShieldCheck,
            tr(en, "Double authentification (2FA)", "Two-factor authentication (2FA)"),
            tr(en, "Code temporaire à 6 chiffres (application 2FA)", "6-digit temporary code (authenticator app)"),
            254.0,
            |ui, _icons, r| {
                let btn_w = 118.0;
                let inp_w = r.width() - btn_w - 8.0;
                let inp_rect = Rect::from_min_size(Pos2::new(r.left(), r.center().y - 16.0), Vec2::new(inp_w, 32.0));
                let btn_rect = Rect::from_min_size(Pos2::new(r.right() - btn_w, r.center().y - 16.0), Vec2::new(btn_w, 32.0));

                let edit = egui::TextEdit::singleline(&mut self.totp_input)
                    .font(FontId::proportional(13.5))
                    .hint_text(RichText::new(tr(en, "Code 6 chiffres", "6-digit code")).color(W_DIM))
                    .margin(Margin::symmetric(10.0, 7.0));
                let er = ui.put(inp_rect, edit);
                if er.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && can_connect {
                    launch_now = true;
                }

                if win11_accent_btn_rect(ui, ctx, btn_rect, tr(en, "Se connecter", "Connect"), can_connect) {
                    launch_now = true;
                }
            },
        );

        if launch_now {
            self.start_connect(ctx);
        }

        if let Some(ref job) = self.connect_job {
            let st = match &*job.lock().unwrap() {
                ConnectJob::Running(s) => s.clone(),
                _ => tr(en, "Connexion…", "Connecting…").into(),
            };
            ui.add_space(6.0);
            info_bar(ui, st.as_str(), false);
        }
        if let Some(ref err) = self.viewer_error {
            ui.add_space(6.0);
            info_bar(ui, err.as_str(), true);
        }

        ui.add_space(16.0);
        section_label(ui, tr(en, "Comportement", "Behavior"));

        let mut fs_changed = false;
        settings_toggle_card(
            ui,
            ctx,
            &mut self.icons,
            "ctrl_fs_toggle",
            Lucide::Fullscreen,
            tr(en, "Plein écran automatique", "Auto fullscreen"),
            tr(en, "Ouvre la session en plein écran avec la barre supérieure RDP auto-masquée", "Opens session in fullscreen with auto-hiding RDP top bar"),
            &mut self.start_fullscreen,
            &mut fs_changed,
        );
        if fs_changed {
            self.persist_conf();
        }

        ui.add_space(3.0);

        let copied = self.is_copied("my_ctrl_key");
        let my_short = short_hex(&self.my_key);
        let mut do_copy = false;
        settings_row(
            ui,
            ctx,
            &mut self.icons,
            "ctrl_my_id",
            Lucide::Lock,
            tr(en, "Clé publique de ce PC", "This PC's public key"),
            &my_short,
            124.0,
            |ui, icons, r| {
                let br = Rect::from_min_size(Pos2::new(r.left(), r.center().y - 15.0), Vec2::new(r.width(), 30.0));
                let (ic, lbl) = if copied {
                    (Lucide::Check, tr(en, "Copiée", "Copied"))
                } else {
                    (Lucide::Copy, tr(en, "Copier ma clé", "Copy key"))
                };
                if win11_neutral_btn_rect(ui, ctx, icons, br, Some(ic), lbl) {
                    do_copy = true;
                }
            },
        );
        if do_copy {
            ctx.copy_text(self.my_key.clone());
            self.mark_copied("my_ctrl_key");
        }
    }

    fn page_host(&mut self, ctx: &egui::Context, ui: &mut Ui) {
        let en = self.lang_en;
        let (active, status_line, in_sess, stats_txt) = if let Some(ref h) = self.host_handle {
            let st = h.state.lock().unwrap().clone();
            let extra = if st.in_session {
                format!(" ({:.0} fps · {:.1} Mb/s)", st.fps, st.mbps)
            } else {
                String::new()
            };
            (true, format!("{}{extra}", st.status), st.in_session, true)
        } else {
            (
                false,
                tr(en, "Ce poste n'accepte aucune connexion entrante pour le moment", "This PC is not accepting incoming connections right now").into(),
                false,
                false,
            )
        };
        let _ = stats_txt;

        // Ligne principale style PowerToys "Light Switch [Off/On]" + bouton Tray
        let mut toggle_host = false;
        let mut hide_tray = false;
        settings_row(
            ui,
            ctx,
            &mut self.icons,
            "host_power_row",
            Lucide::Power,
            if in_sess {
                tr(en, "Session distante en cours", "Remote session active")
            } else if active {
                tr(en, "Partage P2P actif", "P2P sharing active")
            } else {
                tr(en, "Autoriser le contrôle à distance de ce poste", "Allow remote control of this PC")
            },
            &status_line,
            if active { 210.0 } else { 132.0 },
            |ui, icons, r| {
                if active {
                    let tray_r = Rect::from_min_size(Pos2::new(r.left(), r.center().y - 15.0), Vec2::new(112.0, 30.0));
                    let stop_r = Rect::from_min_size(Pos2::new(r.right() - 90.0, r.center().y - 15.0), Vec2::new(90.0, 30.0));
                    if win11_neutral_btn_rect(ui, ctx, icons, tray_r, Some(Lucide::EyeOff), tr(en, "En Tray", "To Tray")) {
                        hide_tray = true;
                    }
                    if win11_neutral_btn_rect(ui, ctx, icons, stop_r, None, tr(en, "Arrêter", "Stop")) {
                        toggle_host = true;
                    }
                } else {
                    let start_r = Rect::from_min_size(Pos2::new(r.left(), r.center().y - 16.0), Vec2::new(r.width(), 32.0));
                    if win11_accent_btn_rect(ui, ctx, start_r, tr(en, "Activer", "Enable"), true) {
                        toggle_host = true;
                    }
                }
            },
        );

        if hide_tray {
            tray::hide_main_window();
        }
        if toggle_host {
            if active {
                self.stop_host();
            } else {
                self.try_start_host();
            }
        }

        if let Some(ref err) = self.host_error {
            ui.add_space(6.0);
            info_bar(ui, err.as_str(), true);
        }

        ui.add_space(3.0);

        let mut auto_host_ch = false;
        settings_toggle_card(
            ui,
            ctx,
            &mut self.icons,
            "host_auto_share",
            Lucide::ShieldCheck,
            tr(en, "Rendre ce poste joignable au lancement", "Make this PC reachable on launch"),
            tr(en, "Active le partage automatiquement si au moins un poste et la 2FA sont configurés", "Automatically starts sharing if at least one peer and 2FA are configured"),
            &mut self.auto_host_on_start,
            &mut auto_host_ch,
        );
        if auto_host_ch {
            self.persist_conf();
        }

        ui.add_space(3.0);

        let mut any_2fa_ch = false;
        settings_toggle_card(
            ui,
            ctx,
            &mut self.icons,
            "host_allow_any_2fa",
            Lucide::ShieldCheck,
            tr(en, "Autoriser tout poste avec un code 2FA valide", "Allow any PC with a valid 2FA code"),
            tr(
                en,
                "Permet de se connecter sans pré-enregistrer la clé du poste contrôleur (2FA toujours obligatoire)",
                "Allows connecting without pre-registering the controller PC's key (2FA still required)",
            ),
            &mut self.allow_any_2fa,
            &mut any_2fa_ch,
        );
        if any_2fa_ch {
            self.persist_conf();
        }

        ui.add_space(16.0);
        section_label(ui, tr(en, "Appairage & Double authentification", "Pairing & Two-Factor Auth"));

        // 1. Clé de ce poste
        let my_short = short_hex(&self.my_key);
        let copied_h = self.is_copied("h_key");
        let mut copy_h = false;
        settings_row(
            ui,
            ctx,
            &mut self.icons,
            "host_my_key",
            Lucide::Monitor,
            tr(en, "Clé publique de ce poste", "This PC's public key"),
            &my_short,
            102.0,
            |ui, icons, r| {
                let br = Rect::from_min_size(Pos2::new(r.left(), r.center().y - 15.0), Vec2::new(r.width(), 30.0));
                let (ic, lbl) = if copied_h {
                    (Lucide::Check, tr(en, "Copiée", "Copied"))
                } else {
                    (Lucide::Copy, tr(en, "Copier", "Copy"))
                };
                if win11_neutral_btn_rect(ui, ctx, icons, br, Some(ic), lbl) {
                    copy_h = true;
                }
            },
        );
        if copy_h {
            ctx.copy_text(self.my_key.clone());
            self.mark_copied("h_key");
        }

        ui.add_space(3.0);

        // 2. Liste des postes autorisés (multi-PC) + ajout rapide
        let peers_snapshot = self.authorized_peers.clone();
        let mut remove_idx: Option<usize> = None;
        for (idx, peer) in peers_snapshot.iter().enumerate() {
            let sub = short_hex(&peer.key);
            settings_row(
                ui,
                ctx,
                &mut self.icons,
                &format!("host_peer_{idx}"),
                Lucide::Lock,
                &peer.name,
                &sub,
                92.0,
                |ui, icons, r| {
                    let br = Rect::from_min_size(Pos2::new(r.left(), r.center().y - 15.0), Vec2::new(r.width(), 30.0));
                    if win11_neutral_btn_rect(ui, ctx, icons, br, Some(Lucide::X), tr(en, "Retirer", "Remove")) {
                        remove_idx = Some(idx);
                    }
                },
            );
            ui.add_space(3.0);
        }
        if let Some(idx) = remove_idx {
            self.authorized_peers.remove(idx);
            self.persist_conf();
            if self.host_handle.is_some() {
                if self.authorized_peers.is_empty() {
                    self.stop_host();
                } else {
                    self.try_start_host();
                }
            }
        }

        // Carte d'ajout d'un nouveau PC autorisé
        {
            let full_w = ui.available_width();
            let (rect, resp) = ui.allocate_exact_size(Vec2::new(full_w, 88.0), Sense::hover());
            let hov_t = ctx.animate_bool_with_time(Id::new("add_peer_card_hov"), resp.hovered(), 0.12);
            ui.painter().rect(
                rect,
                Rounding::same(5.0),
                lerp_color(W_CARD, W_CARD_HOVER, hov_t),
                Stroke::new(1.0_f32, W_CARD_BORDER),
            );
            let tex = self.icons.get(ctx, Lucide::Monitor);
            let ic_rect = Rect::from_center_size(Pos2::new(rect.left() + 25.0, rect.top() + 23.0), Vec2::splat(16.0));
            ui.painter().image(tex.id(), ic_rect, Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)), Color32::from_rgb(205, 205, 205));
            ui.painter().text(
                Pos2::new(rect.left() + 46.0, rect.top() + 23.0),
                Align2::LEFT_CENTER,
                tr(en, "Ajouter un poste autorisé", "Add authorized PC"),
                FontId::proportional(13.2),
                W_TEXT,
            );

            let add_w = 82.0;
            let paste_w = 78.0;
            let name_w = 128.0;
            let y_row = rect.bottom() - 42.0;
            let add_r = Rect::from_min_size(Pos2::new(rect.right() - 16.0 - add_w, y_row), Vec2::new(add_w, 30.0));
            let paste_r = Rect::from_min_size(Pos2::new(add_r.left() - 6.0 - paste_w, y_row), Vec2::new(paste_w, 30.0));
            let name_r = Rect::from_min_size(Pos2::new(rect.left() + 46.0, y_row), Vec2::new(name_w, 30.0));
            let key_r = Rect::from_min_max(
                Pos2::new(name_r.right() + 6.0, y_row),
                Pos2::new((paste_r.left() - 6.0).max(name_r.right() + 80.0), y_row + 30.0),
            );

            let key_ok = config::parse_key32(&self.new_peer_key).is_ok();
            let mut do_add = false;
            let mut do_paste = false;
            let mut child = ui.new_child(egui::UiBuilder::new().max_rect(rect));
            child.put(
                name_r,
                egui::TextEdit::singleline(&mut self.new_peer_name)
                    .font(FontId::proportional(12.2))
                    .hint_text(RichText::new(tr(en, "Nom (ex. Maison)", "Name (e.g. Home)")).color(W_DIM))
                    .margin(Margin::symmetric(8.0, 6.0)),
            );
            child.put(
                key_r,
                egui::TextEdit::singleline(&mut self.new_peer_key)
                    .font(FontId::proportional(12.2))
                    .hint_text(RichText::new(tr(en, "Clé publique (64 car.)", "Public key (64 chars)")).color(W_DIM))
                    .margin(Margin::symmetric(8.0, 6.0)),
            );
            if win11_neutral_btn_rect(&mut child, ctx, &mut self.icons, paste_r, Some(Lucide::ClipboardPaste), tr(en, "Coller", "Paste")) {
                do_paste = true;
            }
            if win11_accent_btn_rect(&mut child, ctx, add_r, tr(en, "Ajouter", "Add"), key_ok) {
                do_add = true;
            }
            if do_paste {
                if let Ok(c) = clipboard::get_text_direct() {
                    self.new_peer_key = c.trim().to_string();
                }
            }
            if do_add && key_ok {
                let k = self.new_peer_key.trim().to_string();
                if !self.authorized_peers.iter().any(|p| p.key == k) {
                    let name = if self.new_peer_name.trim().is_empty() {
                        format!("{} {}", tr(en, "Poste", "PC"), self.authorized_peers.len() + 1)
                    } else {
                        self.new_peer_name.trim().to_string()
                    };
                    self.authorized_peers.push(AuthorizedPeer { name, key: k });
                    self.new_peer_name.clear();
                    self.new_peer_key.clear();
                    self.persist_conf();
                    if self.host_handle.is_some() {
                        self.try_start_host();
                    }
                }
            }
        }

        ui.add_space(3.0);

        // 3. TOTP 2FA
        let has_totp = config::has_secret("totp.secret");
        let mut toggle_qr = false;
        let mut regen_totp = false;
        settings_row(
            ui,
            ctx,
            &mut self.icons,
            "host_totp_cfg",
            Lucide::ShieldCheck,
            tr(en, "Double authentification (TOTP)", "Two-factor auth (TOTP)"),
            if has_totp {
                tr(en, "Configurée — exigée à chaque ouverture de session", "Configured — required on every new session")
            } else {
                tr(en, "Non configurée — génère une clé 2FA avant d'activer le partage", "Not configured — generate a 2FA key before sharing")
            },
            if has_totp { 196.0 } else { 136.0 },
            |ui, icons, r| {
                if has_totp {
                    let regen_r = Rect::from_min_size(Pos2::new(r.left(), r.center().y - 15.0), Vec2::new(90.0, 30.0));
                    let qr_r = Rect::from_min_size(Pos2::new(r.right() - 98.0, r.center().y - 15.0), Vec2::new(98.0, 30.0));
                    if win11_neutral_btn_rect(ui, ctx, icons, regen_r, Some(Lucide::RefreshCw), tr(en, "Nouveau", "New")) {
                        regen_totp = true;
                    }
                    let qlbl = if self.show_qr { tr(en, "Masquer", "Hide") } else { "QR Code" };
                    if win11_neutral_btn_rect(ui, ctx, icons, qr_r, Some(Lucide::QrCode), qlbl) {
                        toggle_qr = true;
                    }
                } else {
                    let gen_r = Rect::from_min_size(Pos2::new(r.left(), r.center().y - 16.0), Vec2::new(r.width(), 32.0));
                    if win11_accent_btn_rect(ui, ctx, gen_r, tr(en, "Générer 2FA", "Generate 2FA"), true) {
                        regen_totp = true;
                    }
                }
            },
        );
        if toggle_qr {
            self.show_qr = !self.show_qr;
        }
        if regen_totp {
            let _ = config::generate_totp_secret();
            self.qr_tex = None;
            self.show_qr = true;
        }

        if self.show_qr {
            if let Ok((b32, uri)) = config::totp_b32_and_uri() {
                ui.add_space(3.0);
                egui::Frame::none()
                    .fill(W_CARD)
                    .stroke(Stroke::new(1.0_f32, W_CARD_BORDER))
                    .rounding(Rounding::same(5.0))
                    .inner_margin(Margin::same(14.0))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            if let Some(tex) = self.ensure_qr_texture(ctx, &uri) {
                                ui.add(egui::Image::new((tex.id(), Vec2::splat(112.0))));
                            }
                            ui.add_space(10.0);
                            ui.vertical(|ui| {
                                ui.label(RichText::new(tr(en, "Scanne ce QR Code dans ton application 2FA", "Scan this QR Code in your authenticator app")).size(13.0).strong());
                                ui.label(RichText::new("Google Authenticator, Aegis ou Ente Auth").size(11.5).color(W_SUBTEXT));
                                ui.add_space(6.0);
                                ui.label(RichText::new(&b32).font(FontId::monospace(12.0)).color(W_TEXT));
                                ui.add_space(4.0);
                                ui.horizontal(|ui| {
                                    let c_b32 = self.is_copied("b32");
                                    if ui.button(if c_b32 { tr(en, "Clé copiée", "Key copied") } else { tr(en, "Copier la clé manuelle", "Copy manual key") }).clicked() {
                                        ctx.copy_text(b32);
                                        self.mark_copied("b32");
                                    }
                                });
                                ui.add_space(6.0);
                                ui.horizontal(|ui| {
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.totp_import_input)
                                            .hint_text(tr(en, "Importer clé Base32...", "Import Base32 key..."))
                                            .desired_width(170.0),
                                    );
                                    if ui.button(tr(en, "Importer", "Import")).clicked() {
                                        match config::import_totp_b32(&self.totp_import_input) {
                                            Ok(()) => {
                                                self.totp_import_input.clear();
                                                self.qr_tex = None;
                                                self.host_error = None;
                                            }
                                            Err(e) => self.host_error = Some(format!("{e:#}")),
                                        }
                                    }
                                });
                            });
                        });
                    });
            }
        }
    }

    fn page_display(&mut self, ctx: &egui::Context, ui: &mut Ui) {
        let en = self.lang_en;
        let mut changed = false;

        // 1. Mode de compression
        let codec_lbl = self.qparams.codec.short_label_tr(en);
        settings_row(
            ui,
            ctx,
            &mut self.icons,
            "disp_codec",
            Lucide::SlidersHorizontal,
            tr(en, "Mode de compression vidéo", "Video compression mode"),
            self.qparams.codec.label_tr(en),
            175.0,
            |ui, icons, r| {
                let dr = Rect::from_min_size(Pos2::new(r.left(), r.center().y - 15.0), Vec2::new(r.width(), 30.0));
                win11_dropdown_rect(ui, ctx, icons, "codec_dd", dr, codec_lbl, |ui| {
                    for m in [CodecMode::Hybrid, CodecMode::Dct444, CodecMode::Dct420, CodecMode::Lossless] {
                        if ui.selectable_value(&mut self.qparams.codec, m, m.label_tr(en)).clicked() {
                            changed = true;
                            ui.memory_mut(|mem| mem.close_popup());
                        }
                    }
                });
            },
        );

        ui.add_space(3.0);

        // 2. Profondeur des couleurs (0 shift de luminance/teinte)
        let depth_lbl = self.qparams.depth.short_label();
        settings_row(
            ui,
            ctx,
            &mut self.icons,
            "disp_depth",
            Lucide::Layers,
            tr(en, "Profondeur de couleur", "Color depth"),
            self.qparams.depth.label_tr(en),
            175.0,
            |ui, icons, r| {
                let dr = Rect::from_min_size(Pos2::new(r.left(), r.center().y - 15.0), Vec2::new(r.width(), 30.0));
                win11_dropdown_rect(ui, ctx, icons, "depth_dd", dr, depth_lbl, |ui| {
                    for d in [BitDepth::Bpc8, BitDepth::Bpc10, BitDepth::Bpc12, BitDepth::Fast16] {
                        if ui.selectable_value(&mut self.qparams.depth, d, d.label_tr(en)).clicked() {
                            changed = true;
                            ui.memory_mut(|mem| mem.close_popup());
                        }
                    }
                });
            },
        );

        ui.add_space(3.0);

        // 3. Niveau de qualité mouvement
        settings_row(
            ui,
            ctx,
            &mut self.icons,
            "disp_quality",
            Lucide::Signal,
            tr(self.lang_en, "Qualité en mouvement", "Motion quality"),
            tr(self.lang_en, "Repasse automatiquement en Sans Perte dès l'arrêt en mode Hybride", "Automatically refines to Lossless when still in Hybrid mode"),
            175.0,
            |ui, _icons, r| {
                let sr = Rect::from_min_size(Pos2::new(r.left(), r.center().y - 11.0), Vec2::new(r.width(), 22.0));
                let mut val = self.qparams.quality as f32;
                if ui
                    .put(sr, egui::Slider::new(&mut val, 35.0..=100.0).suffix(" %"))
                    .changed()
                {
                    self.qparams.quality = val.round() as u8;
                    changed = true;
                }
            },
        );

        ui.add_space(3.0);

        // 4. Cadence maximale
        let fps_lbl = format!("{} FPS", self.qparams.max_fps);
        settings_row(
            ui,
            ctx,
            &mut self.icons,
            "disp_fps",
            Lucide::Monitor,
            tr(self.lang_en, "Fréquence d'images maximale", "Maximum frame rate"),
            tr(self.lang_en, "Cadence cible lors des déplacements de fenêtres et vidéos", "Target frame rate during window dragging and video"),
            175.0,
            |ui, icons, r| {
                let dr = Rect::from_min_size(Pos2::new(r.left(), r.center().y - 15.0), Vec2::new(r.width(), 30.0));
                win11_dropdown_rect(ui, ctx, icons, "fps_dd", dr, &fps_lbl, |ui| {
                    for f in [30u8, 60, 90, 120] {
                        if ui.selectable_value(&mut self.qparams.max_fps, f, format!("{f} FPS")).clicked() {
                            changed = true;
                            ui.memory_mut(|mem| mem.close_popup());
                        }
                    }
                });
            },
        );

        ui.add_space(3.0);

        // 5. Adaptation de ratio
        let scale_lbl = self.scale_mode.label_tr(en);
        settings_row(
            ui,
            ctx,
            &mut self.icons,
            "disp_scale",
            Lucide::Scaling,
            tr(self.lang_en, "Mise à l'échelle sur l'écran local", "Local display scaling"),
            tr(self.lang_en, "Compatible formats paysage, portrait (9:16), ultrawide et 4K", "Supports landscape, portrait (9:16), ultrawide, and 4K"),
            175.0,
            |ui, icons, r| {
                let dr = Rect::from_min_size(Pos2::new(r.left(), r.center().y - 15.0), Vec2::new(r.width(), 30.0));
                win11_dropdown_rect(ui, ctx, icons, "scale_dd", dr, scale_lbl, |ui| {
                    for sm in [ScaleMode::Fit, ScaleMode::Native1To1, ScaleMode::Fill] {
                        if ui.selectable_value(&mut self.scale_mode, sm, sm.label_tr(en)).clicked() {
                            ui.memory_mut(|mem| mem.close_popup());
                        }
                    }
                });
            },
        );

        if changed {
            self.sync_live_quality();
        }

        ui.add_space(3.0);
        let mut cur_ch = false;
        settings_toggle_card(
            ui,
            ctx,
            &mut self.icons,
            "disp_remote_cursor",
            Lucide::Monitor,
            tr(self.lang_en, "Repère du curseur distant", "Remote cursor dot"),
            tr(self.lang_en, "Affiche un point discret à la position exacte du curseur sur le poste distant", "Shows a subtle dot at the exact remote cursor position"),
            &mut self.show_remote_cursor,
            &mut cur_ch,
        );
        if cur_ch {
            self.persist_conf();
        }

        if !self.local_monitors.is_empty() {
            let en = self.lang_en;
            ui.add_space(3.0);
            let cur_lbl = if self.default_monitor == MON_ALL {
                tr(en, "Tous les écrans", "All displays").to_string()
            } else {
                self.local_monitors
                    .iter()
                    .find(|m| m.id == self.default_monitor)
                    .map(|m| if en { format!("Display {} ({}×{})", m.id + 1, m.w, m.h) } else { format!("Écran {} ({}×{})", m.id + 1, m.w, m.h) })
                    .unwrap_or_else(|| tr(en, "Écran 1", "Display 1").into())
            };
            let mons_copy = self.local_monitors.clone();
            let mut mon_changed = false;

            settings_row(
                ui,
                ctx,
                &mut self.icons,
                "host_default_screen",
                Lucide::Layers,
                tr(en, "Écran partagé par défaut", "Default shared display"),
                tr(en, "Modifiable à tout moment depuis la barre supérieure pendant la session", "Can be switched anytime from the top bar during a session"),
                195.0,
                |ui, icons, r| {
                    let dr = Rect::from_min_size(Pos2::new(r.left(), r.center().y - 15.0), Vec2::new(r.width(), 30.0));
                    win11_dropdown_rect(ui, ctx, icons, "host_mon_dd", dr, &cur_lbl, |ui| {
                        for m in &mons_copy {
                            if ui.selectable_value(&mut self.default_monitor, m.id, m.detail_label_tr(en)).clicked() {
                                mon_changed = true;
                                ui.memory_mut(|mem| mem.close_popup());
                            }
                        }
                        if mons_copy.len() > 1
                            && ui
                                .selectable_value(&mut self.default_monitor, MON_ALL, tr(en, "Tous les écrans (Bureau étendu)", "All displays (Extended desktop)"))
                                .clicked()
                        {
                            mon_changed = true;
                            ui.memory_mut(|mem| mem.close_popup());
                        }
                    });
                },
            );
            if mon_changed {
                self.persist_conf();
            }
        }
    }

    fn page_clipboard_net(&mut self, ctx: &egui::Context, ui: &mut Ui) {
        let en = self.lang_en;

        section_label(ui, tr(en, "Général", "General"));

        let mut auto_changed = false;
        settings_toggle_card(
            ui,
            ctx,
            &mut self.icons,
            "host_autostart",
            Lucide::Power,
            tr(en, "Démarrage automatique avec Windows", "Start automatically with Windows"),
            tr(en, "Lance l'application discrètement dans le Tray à l'ouverture de session", "Launches silently in the system tray at Windows sign-in"),
            &mut self.autostart,
            &mut auto_changed,
        );
        if auto_changed {
            if let Err(e) = config::set_autostart(self.autostart) {
                self.host_error = Some(format!("{e:#}"));
                self.autostart = config::is_autostart_enabled();
            }
        }

        ui.add_space(3.0);

        // Langue (FR / EN)
        let mut new_en = self.lang_en;
        settings_row(
            ui,
            ctx,
            &mut self.icons,
            "set_lang_row",
            Lucide::SlidersHorizontal,
            tr(en, "Langue de l'interface", "Interface language"),
            tr(en, "S'applique immédiatement à l'interface et au menu du Tray", "Applies immediately to the UI and system tray menu"),
            150.0,
            |ui, icons, r| {
                let dr = Rect::from_min_size(Pos2::new(r.left(), r.center().y - 15.0), Vec2::new(r.width(), 30.0));
                let cur_lbl = if new_en { "English" } else { "Français" };
                win11_dropdown_rect(ui, ctx, icons, "lang_dd", dr, cur_lbl, |ui| {
                    if ui.selectable_label(!new_en, "Français").clicked() {
                        new_en = false;
                        ui.memory_mut(|m| m.close_popup());
                    }
                    if ui.selectable_label(new_en, "English").clicked() {
                        new_en = true;
                        ui.memory_mut(|m| m.close_popup());
                    }
                });
            },
        );
        if new_en != self.lang_en {
            self.lang_en = new_en;
            self.persist_conf();
        }

        ui.add_space(3.0);

        // Mode avancé (Service Windows SYSTEM)
        let svc_installed = self.service_installed;
        let mut do_install_svc = false;
        settings_row(
            ui,
            ctx,
            &mut self.icons,
            "set_adv_mode",
            Lucide::ShieldCheck,
            tr(en, "Mode avancé (poste distant, admin requis)", "Advanced mode (remote host, admin required)"),
            tr(
                en,
                "Service Windows SYSTEM (écran verrouillé + UAC + vrai Alt+Tab distant)",
                "Windows SYSTEM Service (lock screen + UAC + native remote Alt+Tab)",
            ),
            160.0,
            |ui, icons, r| {
                let br = Rect::from_min_size(Pos2::new(r.left(), r.center().y - 15.0), Vec2::new(r.width(), 30.0));
                let (ic, lbl) = if svc_installed {
                    (Some(Lucide::RefreshCw), tr(en, "Mettre à jour (Admin)", "Update service (Admin)"))
                } else {
                    (None, tr(en, "Installer (Admin)", "Install (Admin)"))
                };
                if win11_neutral_btn_rect(ui, ctx, icons, br, ic, lbl) {
                    do_install_svc = true;
                }
            },
        );
        if do_install_svc {
            crate::update::request_advanced_install();
            self.service_installed = crate::service::is_service_installed();
        }

        ui.add_space(3.0);

        let mut dev_ch = false;
        settings_toggle_card(
            ui,
            ctx,
            &mut self.icons,
            "set_dev_hud",
            Lucide::SlidersHorizontal,
            tr(en, "Mode développeur (HUD & logs d'audit)", "Developer mode (HUD & audit logs)"),
            tr(
                en,
                "Affiche un HUD en direct sur le stream et enregistre les événements dans debug.log",
                "Shows a live HUD overlay on the stream and records events to debug.log",
            ),
            &mut self.dev_hud,
            &mut dev_ch,
        );
        if dev_ch {
            self.persist_conf();
        }
        if self.dev_hud {
            ui.add_space(3.0);
            let mut open_log = false;
            let log_p = viewer::debug_log_path();
            settings_row(
                ui,
                ctx,
                &mut self.icons,
                "set_open_log",
                Lucide::Clipboard,
                tr(en, "Journal d'audit (debug.log)", "Audit log (debug.log)"),
                &log_p.display().to_string(),
                124.0,
                |ui, icons, r| {
                    let br = Rect::from_min_size(Pos2::new(r.left(), r.center().y - 15.0), Vec2::new(r.width(), 30.0));
                    if win11_neutral_btn_rect(ui, ctx, icons, br, None, tr(en, "Ouvrir le log", "Open log")) {
                        open_log = true;
                    }
                },
            );
            if open_log {
                let _ = std::process::Command::new("notepad.exe").arg(&log_p).spawn();
            }
        }

        ui.add_space(16.0);
        section_label(ui, tr(en, "Presse-papiers & Clavier", "Clipboard & Keyboard"));

        let mut clip_ch = false;
        settings_toggle_card(
            ui,
            ctx,
            &mut self.icons,
            "net_clip_sync",
            Lucide::Clipboard,
            tr(en, "Presse-papiers bidirectionnel partagé", "Shared bidirectional clipboard"),
            tr(
                en,
                "Synchronise le texte, les captures d'écran et les fichiers légers (≤ 10 Mo : .txt, .py, .bat…)",
                "Syncs text, screenshots, and small files (≤ 10 MB: .txt, .py, .bat…)",
            ),
            &mut self.clipboard_sync,
            &mut clip_ch,
        );
        if clip_ch {
            self.persist_conf();
        }

        ui.add_space(3.0);

        let mut kb_ch = false;
        settings_toggle_card(
            ui,
            ctx,
            &mut self.icons,
            "net_sys_keys",
            Lucide::Keyboard,
            tr(en, "Rediriger les raccourcis système Windows", "Redirect Windows system shortcuts"),
            tr(
                en,
                "Envoie Win, Alt+Tab, Ctrl+C/V, Win+Shift+S au distant (sinon saisie texte seule)",
                "Sends Win, Alt+Tab, Ctrl+C/V, Win+Shift+S to remote (otherwise plain typing only)",
            ),
            &mut self.capture_sys_keys,
            &mut kb_ch,
        );
        if kb_ch {
            self.persist_conf();
        }

        ui.add_space(16.0);
        section_label(ui, tr(en, "Réseau & Identité", "Network & Identity"));

        let mut reset_sig = false;
        settings_input_card(
            ui,
            ctx,
            &mut self.icons,
            "net_signal_srv",
            Lucide::Signal,
            tr(en, "Serveur de signalisation UDP (Hole Punching P2P)", "UDP signaling server (P2P hole punching)"),
            None,
            &mut self.signal_input,
            DEFAULT_SIGNAL,
            true,
            Lucide::RefreshCw,
            tr(en, "Défaut", "Default"),
            || reset_sig = true,
        );
        if reset_sig {
            self.signal_input = DEFAULT_SIGNAL.into();
            self.persist_conf();
        }
        if self.conf.get("signal_server").map(|s| s.as_str()) != Some(self.signal_input.trim()) {
            self.persist_conf();
        }

        ui.add_space(3.0);

        let mut click_regen = false;
        let mut click_confirm = false;
        let mut click_cancel = false;
        let confirming = self.confirm_regen_id;

        settings_row(
            ui,
            ctx,
            &mut self.icons,
            "net_regen_key",
            Lucide::RefreshCw,
            tr(en, "Identité cryptographique X25519", "X25519 cryptographic identity"),
            tr(en, "Régénère une nouvelle paire de clés (nécessitera un nouvel appairage)", "Generates a new keypair (requires re-pairing)"),
            if confirming { 188.0 } else { 118.0 },
            |ui, icons, r| {
                if !confirming {
                    let br = Rect::from_min_size(Pos2::new(r.left(), r.center().y - 15.0), Vec2::new(r.width(), 30.0));
                    if win11_neutral_btn_rect(ui, ctx, icons, br, None, tr(en, "Régénérer…", "Regenerate…")) {
                        click_regen = true;
                    }
                } else {
                    let c1 = Rect::from_min_size(Pos2::new(r.left(), r.center().y - 15.0), Vec2::new(92.0, 30.0));
                    let c2 = Rect::from_min_size(Pos2::new(r.right() - 88.0, r.center().y - 15.0), Vec2::new(88.0, 30.0));
                    if win11_accent_btn_rect(ui, ctx, c1, tr(en, "Confirmer", "Confirm"), true) {
                        click_confirm = true;
                    }
                    if win11_neutral_btn_rect(ui, ctx, icons, c2, None, tr(en, "Annuler", "Cancel")) {
                        click_cancel = true;
                    }
                }
            },
        );
        if click_regen {
            self.confirm_regen_id = true;
        }
        if click_cancel {
            self.confirm_regen_id = false;
        }
        if click_confirm {
            let (priv_k, pub_k) = crate::crypto::generate_keypair();
            let _ = config::save_secret("identity.key", &priv_k);
            self.my_key = hex::encode(pub_k);
            self.conf.insert("my_key".into(), self.my_key.clone());
            self.persist_conf();
            self.confirm_regen_id = false;
        }

        ui.add_space(14.0);
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 5.0;
            ui.label(RichText::new(tr(en, "Par", "By")).size(11.5).color(W_DIM));
            ui.hyperlink_to(
                RichText::new("Cédric Paladjian").size(11.5).color(W_SUBTEXT),
                "https://cedric-paladjian.com?s=rdx",
            );
            ui.label(RichText::new("·").size(11.5).color(W_DIM));
            ui.hyperlink_to(
                RichText::new("GitHub").size(11.5).color(W_SUBTEXT),
                "https://github.com/cedricpld/RemDX",
            );
        });
    }
}

// ======================= COMPOSANTS POWERTOYS / WINUI 3 SANS DÉBORDEMENT =======================

fn section_label(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).size(13.0).strong().color(W_TEXT));
    ui.add_space(4.0);
}

fn info_bar(ui: &mut Ui, text: &str, is_error: bool) {
    let bg = if is_error {
        Color32::from_rgb(58, 30, 30)
    } else {
        Color32::from_rgb(35, 50, 62)
    };
    let accent = if is_error { W_CLOSE_RED } else { W_ACCENT };
    egui::Frame::none()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, accent.gamma_multiply(0.5)))
        .rounding(Rounding::same(5.0))
        .inner_margin(Margin::symmetric(12.0, 8.0))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(text).size(12.0).color(W_TEXT));
        });
}

/// Ligne de réglage style PowerToys à géométrie explicite `Rect` :
/// réserve `right_w` à droite AVANT de dessiner/rogner le texte à gauche -> 0 débordement possible.
#[allow(clippy::too_many_arguments)]
fn settings_row(
    ui: &mut Ui,
    ctx: &egui::Context,
    icons: &mut IconCache,
    id_str: &str,
    icon: Lucide,
    title: &str,
    subtitle: &str,
    right_w: f32,
    build_right: impl FnOnce(&mut Ui, &mut IconCache, Rect),
) {
    let full_w = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(full_w, 60.0), Sense::hover());
    let hov_t = ctx.animate_bool_with_time(Id::new((id_str, "card_hov")), resp.hovered(), 0.12);
    let fill = lerp_color(W_CARD, W_CARD_HOVER, hov_t);

    ui.painter()
        .rect(rect, Rounding::same(5.0), fill, Stroke::new(1.0_f32, W_CARD_BORDER));

    let safe_right_w = right_w.min((full_w - 140.0).max(80.0));
    let right_rect = Rect::from_min_max(
        Pos2::new(rect.right() - 16.0 - safe_right_w, rect.top()),
        Pos2::new(rect.right() - 16.0, rect.bottom()),
    );

    // Icône gauche
    let tex = icons.get(ctx, icon);
    let ic_rect = Rect::from_center_size(Pos2::new(rect.left() + 25.0, rect.center().y), Vec2::splat(17.0));
    ui.painter().image(
        tex.id(),
        ic_rect,
        Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
        Color32::from_rgb(205, 205, 205),
    );

    // Zone texte strictement clippée avant `right_rect`
    let text_clip = Rect::from_min_max(
        Pos2::new(rect.left() + 46.0, rect.top() + 4.0),
        Pos2::new((right_rect.left() - 12.0).max(rect.left() + 60.0), rect.bottom() - 4.0),
    );
    let tp = ui.painter().with_clip_rect(text_clip);
    tp.text(
        Pos2::new(text_clip.left(), rect.center().y - 8.5),
        Align2::LEFT_CENTER,
        title,
        FontId::proportional(13.2),
        W_TEXT,
    );
    tp.text(
        Pos2::new(text_clip.left(), rect.center().y + 9.5),
        Align2::LEFT_CENTER,
        subtitle,
        FontId::proportional(11.5),
        W_SUBTEXT,
    );

    let mut child = ui.new_child(egui::UiBuilder::new().max_rect(right_rect));
    build_right(&mut child, icons, right_rect);
}

#[allow(clippy::too_many_arguments)]
fn settings_toggle_card(
    ui: &mut Ui,
    ctx: &egui::Context,
    icons: &mut IconCache,
    id_str: &str,
    icon: Lucide,
    title: &str,
    subtitle: &str,
    on: &mut bool,
    changed: &mut bool,
) {
    settings_row(ui, ctx, icons, id_str, icon, title, subtitle, 108.0, |ui, _icons, r| {
        let sw_rect = Rect::from_min_size(Pos2::new(r.right() - 40.0, r.center().y - 10.0), Vec2::new(40.0, 20.0));
        let lbl = if *on { "Activé" } else { "Désactivé" };
        ui.painter().text(
            Pos2::new(sw_rect.left() - 10.0, r.center().y),
            Align2::RIGHT_CENTER,
            lbl,
            FontId::proportional(12.0),
            W_TEXT,
        );
        if win11_switch_rect(ui, ctx, Id::new((id_str, "sw")), sw_rect, on) {
            *changed = true;
        }
    });
}

/// Carte de saisie pleine largeur avec bouton d'action à droite : `ui.put(exact_rect)` empêche tout débordement.
#[allow(clippy::too_many_arguments)]
fn settings_input_card(
    ui: &mut Ui,
    ctx: &egui::Context,
    icons: &mut IconCache,
    id_str: &str,
    icon: Lucide,
    title: &str,
    badge: Option<&str>,
    value: &mut String,
    hint: &str,
    enabled: bool,
    btn_icon: Lucide,
    btn_label: &str,
    on_btn: impl FnOnce(),
) {
    let full_w = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(full_w, 86.0), Sense::hover());
    let hov_t = ctx.animate_bool_with_time(Id::new((id_str, "inp_hov")), resp.hovered(), 0.12);
    ui.painter().rect(
        rect,
        Rounding::same(5.0),
        lerp_color(W_CARD, W_CARD_HOVER, hov_t),
        Stroke::new(1.0_f32, W_CARD_BORDER),
    );

    let tex = icons.get(ctx, icon);
    let ic_rect = Rect::from_center_size(Pos2::new(rect.left() + 25.0, rect.top() + 23.0), Vec2::splat(16.0));
    ui.painter().image(
        tex.id(),
        ic_rect,
        Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
        Color32::from_rgb(205, 205, 205),
    );
    ui.painter().text(
        Pos2::new(rect.left() + 46.0, rect.top() + 23.0),
        Align2::LEFT_CENTER,
        title,
        FontId::proportional(13.2),
        W_TEXT,
    );

    if let Some(btxt) = badge {
        ui.painter().text(
            Pos2::new(rect.right() - 16.0, rect.top() + 23.0),
            Align2::RIGHT_CENTER,
            btxt,
            FontId::proportional(11.5),
            W_OK,
        );
    }

    let btn_w = 92.0;
    let btn_rect = Rect::from_min_size(
        Pos2::new(rect.right() - 16.0 - btn_w, rect.bottom() - 42.0),
        Vec2::new(btn_w, 30.0),
    );
    let inp_rect = Rect::from_min_max(
        Pos2::new(rect.left() + 46.0, rect.bottom() - 42.0),
        Pos2::new((btn_rect.left() - 8.0).max(rect.left() + 120.0), rect.bottom() - 12.0),
    );

    let edit = egui::TextEdit::singleline(value)
        .font(FontId::proportional(12.3))
        .hint_text(RichText::new(hint).color(W_DIM))
        .margin(Margin::symmetric(10.0, 6.5));
    let mut child = ui.new_child(egui::UiBuilder::new().max_rect(rect));
    child.add_enabled_ui(enabled, |ui| {
        ui.put(inp_rect, edit);
    });
    if win11_neutral_btn_rect(&mut child, ctx, icons, btn_rect, Some(btn_icon), btn_label) && enabled {
        on_btn();
    }
}

fn win11_switch_rect(ui: &mut Ui, ctx: &egui::Context, id: Id, rect: Rect, on: &mut bool) -> bool {
    let resp = ui.interact(rect, id, Sense::click());
    let mut changed = false;
    if resp.clicked() {
        *on = !*on;
        changed = true;
    }
    let t = ctx.animate_bool_with_time(id.with("anim"), *on, 0.13);
    let fill = if *on {
        if resp.hovered() { W_ACCENT_HOVER } else { W_ACCENT }
    } else if resp.hovered() {
        Color32::from_rgb(52, 52, 52)
    } else {
        Color32::from_rgb(35, 35, 35)
    };
    let stroke = if *on {
        Stroke::NONE
    } else {
        Stroke::new(1.2_f32, Color32::from_rgb(150, 150, 150))
    };
    ui.painter().rect(rect, Rounding::same(10.0), fill, stroke);
    let tx = egui::lerp((rect.left() + 10.0)..=(rect.right() - 10.0), t);
    let thumb_col = if *on {
        Color32::from_rgb(16, 20, 24)
    } else {
        Color32::from_rgb(206, 206, 206)
    };
    ui.painter().circle_filled(Pos2::new(tx, rect.center().y), 6.0, thumb_col);
    changed
}

fn win11_accent_btn_rect(ui: &mut Ui, ctx: &egui::Context, rect: Rect, label: &str, enabled: bool) -> bool {
    let id = ui.make_persistent_id(("acc_btn", label, rect.left() as i32, rect.top() as i32));
    let sense = if enabled { Sense::click() } else { Sense::hover() };
    let resp = ui.interact(rect, id, sense);
    let pressed = enabled && resp.is_pointer_button_down_on();
    let hov = ctx.animate_bool_with_time(id.with("h"), resp.hovered() && enabled && !pressed, 0.10);
    let fill = if !enabled {
        Color32::from_rgb(55, 55, 55)
    } else if pressed {
        W_ACCENT_PRESS
    } else {
        lerp_color(W_ACCENT, W_ACCENT_HOVER, hov)
    };
    let draw_r = if pressed { rect.shrink(0.6) } else { rect };
    ui.painter().rect_filled(draw_r, Rounding::same(5.0), fill);
    ui.painter().text(
        draw_r.center() + Vec2::new(0.0, if pressed { 0.7 } else { 0.0 }),
        Align2::CENTER_CENTER,
        label,
        FontId::proportional(12.8),
        if enabled { W_ACCENT_TEXT } else { W_DIM },
    );
    enabled && resp.clicked()
}

fn win11_neutral_btn_rect(
    ui: &mut Ui,
    ctx: &egui::Context,
    icons: &mut IconCache,
    rect: Rect,
    icon: Option<Lucide>,
    label: &str,
) -> bool {
    let id = ui.make_persistent_id(("neu_btn", label, rect.left() as i32, rect.top() as i32));
    let resp = ui.interact(rect, id, Sense::click());
    let pressed = resp.is_pointer_button_down_on();
    let hov = ctx.animate_bool_with_time(id.with("h"), resp.hovered() && !pressed, 0.10);
    let fill = if pressed {
        W_BTN_PRESS
    } else {
        lerp_color(W_BTN, W_BTN_HOVER, hov)
    };
    let draw_r = if pressed { rect.shrink(0.5) } else { rect };
    let y_shift = if pressed { 0.7 } else { 0.0 };
    ui.painter()
        .rect(draw_r, Rounding::same(5.0), fill, Stroke::new(1.0_f32, W_BTN_BORDER));

    let fg = if pressed { W_SUBTEXT } else { W_TEXT };
    if let Some(ic) = icon {
        let tex = icons.get(ctx, ic);
        let galley = ui
            .painter()
            .layout_no_wrap(label.to_string(), FontId::proportional(12.3), fg);
        let total_w = 14.0 + 6.0 + galley.size().x;
        let start_x = draw_r.center().x - total_w * 0.5;
        let ic_rect = Rect::from_center_size(Pos2::new(start_x + 7.0, draw_r.center().y + y_shift), Vec2::splat(14.0));
        ui.painter()
            .image(tex.id(), ic_rect, Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)), fg);
        ui.painter().text(
            Pos2::new(start_x + 20.0, draw_r.center().y + y_shift),
            Align2::LEFT_CENTER,
            label,
            FontId::proportional(12.3),
            fg,
        );
    } else {
        ui.painter().text(
            draw_r.center() + Vec2::new(0.0, y_shift),
            Align2::CENTER_CENTER,
            label,
            FontId::proportional(12.3),
            fg,
        );
    }
    resp.clicked()
}

fn win11_dropdown_rect(
    ui: &mut Ui,
    ctx: &egui::Context,
    icons: &mut IconCache,
    id_salt: &str,
    rect: Rect,
    current_label: &str,
    menu_contents: impl FnOnce(&mut Ui),
) {
    let pop_id = ui.make_persistent_id(id_salt);
    let resp = ui.interact(rect, pop_id.with("btn"), Sense::click());
    let fill = if resp.hovered() { W_BTN_HOVER } else { W_BTN };
    ui.painter()
        .rect(rect, Rounding::same(5.0), fill, Stroke::new(1.0_f32, W_BTN_BORDER));

    let text_clip = Rect::from_min_max(rect.min, Pos2::new(rect.right() - 26.0, rect.bottom()));
    ui.painter().with_clip_rect(text_clip).text(
        Pos2::new(rect.left() + 10.0, rect.center().y),
        Align2::LEFT_CENTER,
        current_label,
        FontId::proportional(12.2),
        W_TEXT,
    );

    let chev = icons.get(ctx, Lucide::ChevronDown);
    let ic_rect = Rect::from_center_size(Pos2::new(rect.right() - 14.0, rect.center().y), Vec2::splat(13.5));
    ui.painter().image(
        chev.id(),
        ic_rect,
        Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
        W_SUBTEXT,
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
            ui.set_min_width(rect.width().max(220.0));
            menu_contents(ui);
        },
    );
}

fn pill_chip_fixed(ui: &mut Ui, label: &str, selected: bool, width: f32) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(width.max(24.0), 26.0), Sense::click());
    let pressed = resp.is_pointer_button_down_on();
    let (fill, stroke, fg) = if selected {
        (if pressed { W_ACCENT_PRESS } else { W_ACCENT }, Stroke::NONE, W_ACCENT_TEXT)
    } else if pressed {
        (W_BTN_PRESS, Stroke::new(1.0_f32, W_BTN_BORDER), W_SUBTEXT)
    } else if resp.hovered() {
        (W_BTN_HOVER, Stroke::new(1.0_f32, W_BTN_BORDER), W_TEXT)
    } else {
        (W_BTN, Stroke::new(1.0_f32, W_CARD_BORDER), W_SUBTEXT)
    };
    ui.painter().rect(rect, Rounding::same(5.0), fill, stroke);
    ui.painter().text(rect.center(), Align2::CENTER_CENTER, label, FontId::proportional(11.8), fg);
    resp
}

fn compact_toggle_line(ui: &mut Ui, label: &str, val: &mut bool, changed: &mut bool) {
    let w = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(w, 24.0), Sense::hover());
    ui.painter().text(
        Pos2::new(rect.left(), rect.center().y),
        Align2::LEFT_CENTER,
        label,
        FontId::proportional(12.0),
        W_TEXT,
    );
    let sw_r = Rect::from_min_size(Pos2::new(rect.right() - 40.0, rect.center().y - 10.0), Vec2::new(40.0, 20.0));
    let ctx = ui.ctx().clone();
    if win11_switch_rect(ui, &ctx, ui.make_persistent_id(("fly_sw", label)), sw_r, val) {
        *changed = true;
    }
}

fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let mix = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgba_unmultiplied(mix(a.r(), b.r()), mix(a.g(), b.g()), mix(a.b(), b.b()), 255)
}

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
    if let Some(pos) = resp
        .hover_pos()
        .or_else(|| ctx.input(|i| i.pointer.interact_pos()))
        .or_else(|| ctx.input(|i| i.pointer.latest_pos()))
    {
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

fn remote_cursor_to_egui(shape: u8) -> egui::CursorIcon {
    match shape {
        1 => egui::CursorIcon::Text,
        2 => egui::CursorIcon::PointingHand,
        3 => egui::CursorIcon::ResizeHorizontal,
        4 => egui::CursorIcon::ResizeVertical,
        5 => egui::CursorIcon::ResizeNwSe,
        6 => egui::CursorIcon::ResizeNeSw,
        7 => egui::CursorIcon::Move,
        8 => egui::CursorIcon::Wait,
        9 => egui::CursorIcon::NotAllowed,
        10 => egui::CursorIcon::Crosshair,
        _ => egui::CursorIcon::Default,
    }
}

#[inline]
fn tr(en: bool, fr: &'static str, en_s: &'static str) -> &'static str {
    if en { en_s } else { fr }
}

fn short_hex(s: &str) -> String {
    if s.len() > 28 {
        format!("{} … {}", &s[..14], &s[s.len() - 14..])
    } else {
        s.to_string()
    }
}
