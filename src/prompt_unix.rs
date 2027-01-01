//! Linux/macOS confirmation dialog for `operguard request`.
//! Prefers a native egui window with the same No / Explain / Allow once flow as Windows.
//! Falls back to osascript (macOS) or zenity/kdialog (Linux) when the GUI toolkit cannot start.

use super::{Decision, PromptInfo, format_risk_title};
use anyhow::{Context, Result};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub fn ask_owner_unix(info: &PromptInfo<'_>) -> Decision {
    match try_native_dialog(info) {
        Ok(decision) => decision,
        Err(err) => {
            eprintln!("OPERGUARD: native dialog unavailable ({err:#}); trying platform fallback.");
            fallback_dialog(info)
        }
    }
}

pub fn render_preview_bmp_unix(_info: &PromptInfo<'_>, _out: &Path) -> Result<()> {
    anyhow::bail!("BMP preview rendering is supported on Windows only")
}

fn display_available() -> bool {
    if cfg!(target_os = "macos") {
        return true;
    }
    std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some()
}

fn try_native_dialog(info: &PromptInfo<'_>) -> Result<Decision> {
    if !display_available() {
        anyhow::bail!("no graphical display (DISPLAY/WAYLAND_DISPLAY unset)");
    }
    let owned = OwnedPrompt::from(info);
    let decision = Arc::new(Mutex::new(Decision::Deny));
    let decision_clone = Arc::clone(&decision);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        run_native_dialog(owned, decision_clone)
    }));
    match result {
        Ok(Ok(())) => Ok(*decision.lock().unwrap_or_else(|e| e.into_inner())),
        Ok(Err(err)) => Err(err),
        Err(_) => anyhow::bail!("native dialog panicked while starting the GUI"),
    }
}

struct OwnedPrompt {
    risk_reason: String,
    reason: String,
    command: String,
    cwd: String,
    timeout_secs: u64,
}

impl OwnedPrompt {
    fn from(info: &PromptInfo<'_>) -> Self {
        Self {
            risk_reason: info.risk_reason.to_string(),
            reason: info.reason.to_string(),
            command: info.command.to_string(),
            cwd: info.cwd.display().to_string(),
            timeout_secs: info.timeout_secs.clamp(10, 600),
        }
    }
}

fn run_native_dialog(info: OwnedPrompt, decision: Arc<Mutex<Decision>>) -> Result<()> {
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("operguard · confirm command")
            .with_inner_size([640.0, 430.0])
            .with_min_inner_size([560.0, 380.0])
            .with_always_on_top()
            .with_resizable(true),
        centered: true,
        ..Default::default()
    };
    eframe::run_native(
        "operguard · confirm command",
        options,
        Box::new(move |_cc| Ok(Box::new(DialogApp::new(info, decision)))),
    )
    .map_err(|err| anyhow::anyhow!("failed to open native dialog: {err}"))
}

struct DialogApp {
    info: OwnedPrompt,
    decision: Arc<Mutex<Decision>>,
    start: Instant,
    buttons_enabled: bool,
}

impl DialogApp {
    fn new(info: OwnedPrompt, decision: Arc<Mutex<Decision>>) -> Self {
        Self {
            info,
            decision,
            start: Instant::now(),
            buttons_enabled: false,
        }
    }

    fn finish(&mut self, ctx: &eframe::egui::Context, decision: Decision) {
        *self.decision.lock().unwrap_or_else(|e| e.into_inner()) = decision;
        ctx.send_viewport_cmd(eframe::egui::ViewportCommand::Close);
    }
}

impl eframe::App for DialogApp {
    fn update(&mut self, ctx: &eframe::egui::Context, _frame: &mut eframe::Frame) {
        apply_theme(ctx);
        let elapsed = self.start.elapsed();
        if !self.buttons_enabled && elapsed >= Duration::from_secs(1) {
            self.buttons_enabled = true;
        }
        if elapsed >= Duration::from_secs(self.info.timeout_secs) {
            self.finish(ctx, Decision::Timeout);
            return;
        }

        if ctx.input(|i| i.key_pressed(eframe::egui::Key::Escape)) {
            self.finish(ctx, Decision::Deny);
            return;
        }
        if self.buttons_enabled && ctx.input(|i| i.key_pressed(eframe::egui::Key::Enter)) {
            self.finish(ctx, Decision::Deny);
            return;
        }

        eframe::egui::CentralPanel::default()
            .frame(
                eframe::egui::Frame::NONE
                    .fill(eframe::egui::Color32::from_rgb(22, 25, 31))
                    .inner_margin(eframe::egui::Margin::same(20)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let (rect, _) =
                        ui.allocate_exact_size(eframe::egui::vec2(4.0, 22.0), eframe::egui::Sense::hover());
                    ui.painter().rect_filled(
                        rect,
                        3.0,
                        eframe::egui::Color32::from_rgb(217, 155, 56),
                    );
                    ui.add_space(8.0);
                    ui.label(
                        eframe::egui::RichText::new(format_risk_title(&self.info.risk_reason))
                            .size(18.0)
                            .strong()
                            .color(eframe::egui::Color32::from_rgb(232, 236, 244)),
                    );
                });
                ui.add_space(12.0);
                meta_row(ui, "Reason", &self.info.reason);
                meta_row(ui, "Directory", &self.info.cwd);
                ui.add_space(8.0);
                ui.label(
                    eframe::egui::RichText::new("Command")
                        .size(12.0)
                        .color(eframe::egui::Color32::from_rgb(134, 145, 162)),
                );
                eframe::egui::Frame::NONE
                    .fill(eframe::egui::Color32::from_rgb(30, 35, 44))
                    .stroke(eframe::egui::Stroke::new(
                        1.0_f32,
                        eframe::egui::Color32::from_rgb(45, 53, 66),
                    ))
                    .corner_radius(10.0)
                    .inner_margin(eframe::egui::Margin::same(12))
                    .show(ui, |ui| {
                        eframe::egui::ScrollArea::vertical()
                            .max_height(90.0)
                            .show(ui, |ui| {
                                ui.label(
                                    eframe::egui::RichText::new(&self.info.command)
                                        .monospace()
                                        .color(eframe::egui::Color32::from_rgb(232, 236, 244)),
                                );
                            });
                    });
                ui.add_space(16.0);
                ui.horizontal(|ui| {
                    ui.add_enabled_ui(self.buttons_enabled, |ui| {
                        if ui
                            .add_sized([112.0, 34.0], eframe::egui::Button::new("No"))
                            .clicked()
                        {
                            self.finish(ui.ctx(), Decision::Deny);
                        }
                        if ui
                            .add_sized([112.0, 34.0], eframe::egui::Button::new("Explain"))
                            .clicked()
                        {
                            self.finish(ui.ctx(), Decision::Explain);
                        }
                        ui.with_layout(
                            eframe::egui::Layout::right_to_left(eframe::egui::Align::Center),
                            |ui| {
                                let allow = eframe::egui::Button::new(
                                    eframe::egui::RichText::new("Allow once").color(
                                        eframe::egui::Color32::from_rgb(238, 188, 108),
                                    ),
                                )
                                .fill(eframe::egui::Color32::from_rgb(58, 43, 27));
                                if ui.add_sized([128.0, 34.0], allow).clicked() {
                                    self.finish(ui.ctx(), Decision::AllowOnce);
                                }
                            },
                        );
                    });
                });
                ui.add_space(10.0);
                let footer = if !self.buttons_enabled {
                    "Buttons unlock in 1 s  ·  Esc = No".to_string()
                } else {
                    let rem = self
                        .info
                        .timeout_secs
                        .saturating_sub(elapsed.as_secs());
                    format!("Times out in {rem} s  ·  Enter / Esc = No")
                };
                ui.label(
                    eframe::egui::RichText::new(footer)
                        .size(12.0)
                        .color(eframe::egui::Color32::from_rgb(104, 115, 132)),
                );
            });

        ctx.request_repaint_after(Duration::from_millis(200));
    }
}

fn meta_row(ui: &mut eframe::egui::Ui, label: &str, value: &str) {
    ui.horizontal(|ui| {
        ui.add_sized(
            [72.0, 18.0],
            eframe::egui::Label::new(
                eframe::egui::RichText::new(label)
                    .size(12.0)
                    .color(eframe::egui::Color32::from_rgb(134, 145, 162)),
            ),
        );
        ui.label(
            eframe::egui::RichText::new(value).color(eframe::egui::Color32::from_rgb(212, 219, 230)),
        );
    });
}

fn apply_theme(ctx: &eframe::egui::Context) {
    let mut visuals = eframe::egui::Visuals::dark();
    visuals.window_fill = eframe::egui::Color32::from_rgb(22, 25, 31);
    visuals.panel_fill = eframe::egui::Color32::from_rgb(22, 25, 31);
    visuals.override_text_color = Some(eframe::egui::Color32::from_rgb(212, 219, 230));
    ctx.set_visuals(visuals);
}

fn fallback_dialog(info: &PromptInfo<'_>) -> Decision {
    if cfg!(target_os = "macos") {
        return macos_osascript(info).unwrap_or_else(|err| {
            eprintln!("OPERGUARD: macOS dialog failed ({err:#}); denying.");
            Decision::Deny
        });
    }
    if let Ok(decision) = linux_zenity(info) {
        return decision;
    }
    if let Ok(decision) = linux_kdialog(info) {
        return decision;
    }
    eprintln!(
        "OPERGUARD: no confirmation dialog is available on this Linux session \
         (need a display plus the built-in GUI, zenity, or kdialog). Denying."
    );
    Decision::Deny
}

fn dialog_body(info: &PromptInfo<'_>) -> String {
    format!(
        "{}\n\nReason: {}\nDirectory: {}\n\n{}",
        format_risk_title(info.risk_reason),
        info.reason,
        info.cwd.display(),
        info.command
    )
}

fn linux_zenity(info: &PromptInfo<'_>) -> Result<Decision> {
    let timeout = info.timeout_secs.clamp(10, 600).to_string();
    let output = Command::new("zenity")
        .args([
            "--question",
            "--title=operguard · confirm command",
            "--ok-label=Allow once",
            "--cancel-label=No",
            "--extra-button=Explain",
            "--width=520",
            &format!("--timeout={timeout}"),
            "--text",
            &dialog_body(info),
        ])
        .output()
        .context("zenity not available")?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    if stdout.trim() == "Explain" {
        return Ok(Decision::Explain);
    }
    match output.status.code() {
        Some(0) => Ok(Decision::AllowOnce),
        Some(1) => Ok(Decision::Deny),
        Some(5) => Ok(Decision::Timeout),
        _ => Ok(Decision::Deny),
    }
}

fn linux_kdialog(info: &PromptInfo<'_>) -> Result<Decision> {
    let output = Command::new("kdialog")
        .args([
            "--title",
            "operguard · confirm command",
            "--yesnocancel",
            &dialog_body(info),
            "--yes-label",
            "Allow once",
            "--no-label",
            "No",
            "--cancel-label",
            "Explain",
        ])
        .output()
        .context("kdialog not available")?;
    match output.status.code() {
        Some(0) => Ok(Decision::AllowOnce),
        Some(1) => Ok(Decision::Deny),
        Some(2) => Ok(Decision::Explain),
        _ => Ok(Decision::Deny),
    }
}

fn macos_osascript(info: &PromptInfo<'_>) -> Result<Decision> {
    std::thread::sleep(Duration::from_secs(1));
    let timeout = info.timeout_secs.clamp(10, 600);
    let body = applescript_escape(&dialog_body(info));
    let script = format!(
        r#"set theResult to display dialog "{body}" buttons {{"No", "Explain", "Allow once"}} default button "No" cancel button "No" with title "operguard · confirm command" giving up after {timeout}
if gave up of theResult then
  return "timeout"
end if
return button returned of theResult"#
    );
    let output = Command::new("osascript")
        .args(["-e", &script])
        .output()
        .context("osascript not available")?;
    if !output.status.success() {
        return Ok(Decision::Deny);
    }
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(match text.trim() {
        "Allow once" => Decision::AllowOnce,
        "Explain" => Decision::Explain,
        "timeout" => Decision::Timeout,
        _ => Decision::Deny,
    })
}

fn applescript_escape(raw: &str) -> String {
    raw.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}
