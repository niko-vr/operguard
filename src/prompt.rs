//! Native confirmation dialog for `operguard request` (No / Explain / Allow once).
//! Windows uses a Win32 dialog. Linux and macOS use a native GUI window with the same
//! buttons, 1-second click guard, default No, and timeout. Platform fallbacks: osascript
//! on macOS, zenity/kdialog on Linux. Includes an offscreen GDI BMP preview mode
//! (`--preview-bmp`) on Windows that never shows a window.

use std::path::Path;

#[cfg(not(windows))]
#[path = "prompt_unix.rs"]
mod prompt_unix;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    AllowOnce,
    Deny,
    Explain,
    Timeout,
}

#[derive(Debug, Clone)]
pub struct PromptInfo<'a> {
    pub risk_reason: &'a str,
    pub reason: &'a str,
    pub command: &'a str,
    pub cwd: &'a Path,
    pub timeout_secs: u64,
}

fn format_risk_title(raw: &str) -> String {
    if let Some(first) = raw.chars().next() {
        let mut s = first.to_uppercase().collect::<String>();
        s.push_str(&raw[first.len_utf8()..]);
        s
    } else {
        "Confirm guarded command".into()
    }
}

#[cfg(not(windows))]
pub fn ask_owner(info: &PromptInfo<'_>) -> Decision {
    prompt_unix::ask_owner_unix(info)
}

#[cfg(not(windows))]
pub fn render_preview_bmp(info: &PromptInfo<'_>, out: &Path) -> anyhow::Result<()> {
    prompt_unix::render_preview_bmp_unix(info, out)
}

#[cfg(windows)]
pub fn ask_owner(info: &PromptInfo<'_>) -> Decision {
    win::ask_owner_win(info)
}

#[cfg(windows)]
pub fn render_preview_bmp(info: &PromptInfo<'_>, out: &Path) -> anyhow::Result<()> {
    win::render_preview_bmp_win(info, out)
}

#[cfg(windows)]
mod win {
    use super::{Decision, PromptInfo, format_risk_title};
    use anyhow::{Context, Result};
    use core::ffi::c_void;
    use std::ffi::OsStr;
    use std::fs;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr::{null, null_mut};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, RECT, WPARAM};
    use windows_sys::Win32::Graphics::Gdi::{
        BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateCompatibleDC, CreateDIBSection, CreateFontW,
        CreatePen, CreateSolidBrush, DIB_RGB_COLORS, DT_CENTER, DT_EDITCONTROL, DT_LEFT,
        DT_SINGLELINE, DT_VCENTER, DT_WORDBREAK, DeleteDC, DeleteObject, DrawTextW, FillRect,
        GetDC, GetDeviceCaps, HBRUSH, HDC, HFONT, HPEN, InvalidateRect, LOGPIXELSY, PS_SOLID,
        ReleaseDC, RoundRect, SelectObject, SetBkColor, SetBkMode, SetTextColor, TRANSPARENT,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, GetFocus, SetFocus};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        BS_OWNERDRAW, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
        ES_AUTOVSCROLL, ES_MULTILINE, ES_READONLY, GWLP_USERDATA, GetClientRect, GetMessageW,
        GetWindowLongPtrW, KillTimer, MSG, PostQuitMessage, RegisterClassW, SPI_GETWORKAREA,
        SW_SHOW, SWP_NOZORDER, SendMessageW, SetForegroundWindow, SetTimer, SetWindowLongPtrW,
        SetWindowPos, SetWindowTextW, ShowWindow, SystemParametersInfoW, TranslateMessage,
        WM_CLOSE, WM_COMMAND, WM_CTLCOLOREDIT, WM_CTLCOLORSTATIC, WM_DESTROY, WM_DRAWITEM,
        WM_KEYDOWN, WM_PAINT, WM_SETFONT, WM_TIMER, WNDCLASSW, WS_CAPTION, WS_CHILD,
        WS_EX_DLGMODALFRAME, WS_EX_TOPMOST, WS_POPUP, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE,
        WS_VSCROLL,
    };

    #[repr(C)]
    struct DrawItemStruct {
        ctl_type: u32,
        ctl_id: u32,
        item_id: u32,
        item_action: u32,
        item_state: u32,
        hwnd_item: HWND,
        hdc: HDC,
        rc_item: RECT,
        item_data: usize,
    }

    const ODS_SELECTED: u32 = 0x0001;
    const ODS_DISABLED: u32 = 0x0004;
    const ODS_FOCUS: u32 = 0x0010;

    #[link(name = "dwmapi")]
    unsafe extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: HWND,
            dw_attribute: u32,
            pv_attribute: *const c_void,
            cb_attribute: u32,
        ) -> i32;
    }

    #[link(name = "user32")]
    unsafe extern "system" {
        fn SetProcessDpiAwarenessContext(value: isize) -> i32;
        fn SetProcessDPIAware() -> i32;
        fn GetDpiForSystem() -> u32;
    }

    const DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2: isize = -4;

    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    const DWMWA_BORDER_COLOR: u32 = 34;
    const DWMWA_CAPTION_COLOR: u32 = 35;
    const DWMWA_TEXT_COLOR: u32 = 36;
    const DWMWCP_ROUND: u32 = 2;

    const ID_YES: usize = 1001;
    const ID_NO: usize = 1002;
    const ID_EXPLAIN: usize = 1003;
    const TIMER_ID: usize = 1;
    const BUTTON_DELAY: Duration = Duration::from_millis(1000);

    const fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
        (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
    }

    const BG_WINDOW: COLORREF = rgb(22, 25, 31);
    const BG_CARD: COLORREF = rgb(30, 35, 44);
    const BORDER_CARD: COLORREF = rgb(45, 53, 66);
    const DIVIDER: COLORREF = rgb(37, 43, 54);
    const BORDER_WIN: COLORREF = rgb(46, 52, 64);

    const FG_TITLE: COLORREF = rgb(232, 236, 244);
    const FG_TEXT: COLORREF = rgb(212, 219, 230);
    const FG_LABEL: COLORREF = rgb(134, 145, 162);
    const FG_MUTED: COLORREF = rgb(104, 115, 132);
    const FG_CAPTION: COLORREF = rgb(176, 185, 198);
    const ACCENT_AMBER: COLORREF = rgb(217, 155, 56);

    const BTN_NO_BG: COLORREF = rgb(45, 52, 65);
    const BTN_NO_BG_PRESS: COLORREF = rgb(57, 66, 82);
    const BTN_NO_BORDER: COLORREF = rgb(72, 83, 102);
    const BTN_NO_FOCUS: COLORREF = rgb(120, 138, 164);

    const BTN_EXP_BG: COLORREF = rgb(29, 34, 43);
    const BTN_EXP_BG_PRESS: COLORREF = rgb(40, 46, 58);
    const BTN_EXP_BORDER: COLORREF = rgb(50, 58, 72);

    const BTN_YES_BG: COLORREF = rgb(58, 43, 27);
    const BTN_YES_BG_PRESS: COLORREF = rgb(74, 54, 32);
    const BTN_YES_BORDER: COLORREF = rgb(122, 86, 43);
    const BTN_YES_TEXT: COLORREF = rgb(238, 188, 108);

    const BTN_DIS_BG: COLORREF = rgb(26, 30, 38);
    const BTN_DIS_BORDER: COLORREF = rgb(40, 46, 56);
    const BTN_DIS_TEXT: COLORREF = rgb(95, 104, 120);

    fn wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    struct DialogState {
        decision: Decision,
        start: Instant,
        timeout: Duration,
        buttons_enabled: bool,
        scale: f32,
        card_rect: RECT,
        divider_y: i32,
        accent_rect: RECT,
        hwnd_yes: HWND,
        hwnd_no: HWND,
        hwnd_exp: HWND,
        hwnd_title: HWND,
        hwnd_meta_labels: Vec<HWND>,
        hwnd_timer_lbl: HWND,
        edit_cmd: HWND,
        font_ui: HFONT,
        font_btn: HFONT,
        brush_bg: HBRUSH,
        brush_card: HBRUSH,
    }

    unsafe fn enable_dpi_awareness() {
        unsafe {
            if SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) == 0 {
                let _ = SetProcessDPIAware();
            }
        }
    }

    unsafe fn dpi_scale() -> f32 {
        unsafe {
            let sys_dpi = GetDpiForSystem();
            let dpi = if sys_dpi >= 96 {
                sys_dpi as i32
            } else {
                let hdc = GetDC(null_mut());
                if !hdc.is_null() {
                    let d = GetDeviceCaps(hdc, LOGPIXELSY as i32);
                    ReleaseDC(null_mut(), hdc);
                    d
                } else {
                    96
                }
            };
            (dpi as f32 / 96.0).clamp(1.0, 2.5)
        }
    }

    unsafe fn make_font(px: i32, weight: i32, face: &str) -> HFONT {
        let f = wide(face);
        unsafe { CreateFontW(-px, 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, 5, 0, f.as_ptr()) }
    }

    unsafe fn set_font(hwnd: HWND, font: HFONT) {
        if !hwnd.is_null() && !font.is_null() {
            unsafe {
                SendMessageW(hwnd, WM_SETFONT, font as WPARAM, 1);
            }
        }
    }

    unsafe fn apply_dwm_dark(hwnd: HWND) {
        unsafe {
            let dark: i32 = 1;
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE,
                (&dark as *const i32).cast(),
                core::mem::size_of::<i32>() as u32,
            );
            let corner: u32 = DWMWCP_ROUND;
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_WINDOW_CORNER_PREFERENCE,
                (&corner as *const u32).cast(),
                core::mem::size_of::<u32>() as u32,
            );
            let caption = BG_WINDOW;
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_CAPTION_COLOR,
                (&caption as *const COLORREF).cast(),
                core::mem::size_of::<COLORREF>() as u32,
            );
            let text = FG_CAPTION;
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_TEXT_COLOR,
                (&text as *const COLORREF).cast(),
                core::mem::size_of::<COLORREF>() as u32,
            );
            let border = BORDER_WIN;
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_BORDER_COLOR,
                (&border as *const COLORREF).cast(),
                core::mem::size_of::<COLORREF>() as u32,
            );
        }
    }

    unsafe fn draw_round_rect(hdc: HDC, rc: &RECT, radius: i32, bg: COLORREF, border: COLORREF) {
        unsafe {
            let pen: HPEN = CreatePen(PS_SOLID as i32, 1, border);
            let brush: HBRUSH = CreateSolidBrush(bg);
            let old_pen = SelectObject(hdc, pen);
            let old_brush = SelectObject(hdc, brush);
            RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, radius, radius);
            SelectObject(hdc, old_brush);
            SelectObject(hdc, old_pen);
            DeleteObject(brush);
            DeleteObject(pen);
        }
    }

    unsafe fn draw_button_face(
        hdc: HDC,
        rc_item: &RECT,
        radius: i32,
        bg: COLORREF,
        border: COLORREF,
        fg: COLORREF,
        label: &str,
        font: HFONT,
    ) {
        unsafe {
            draw_round_rect(hdc, rc_item, radius, bg, border);
            SetBkMode(hdc, TRANSPARENT as i32);
            SetTextColor(hdc, fg);
            let old_font = SelectObject(hdc, font);
            let mut rc = *rc_item;
            let wtext = wide(label);
            DrawTextW(
                hdc,
                wtext.as_ptr(),
                (wtext.len() - 1) as i32,
                &mut rc,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );
            SelectObject(hdc, old_font);
        }
    }

    unsafe fn draw_button(st: &DialogState, di: &DrawItemStruct) {
        unsafe {
            let id = di.ctl_id as usize;
            let disabled = (di.item_state & ODS_DISABLED) != 0;
            let pressed = (di.item_state & ODS_SELECTED) != 0;
            let focused = (di.item_state & ODS_FOCUS) != 0;

            let (bg, border, fg, label) = match id {
                ID_NO if disabled => (BTN_DIS_BG, BTN_DIS_BORDER, BTN_DIS_TEXT, "No"),
                ID_EXPLAIN if disabled => (BTN_DIS_BG, BTN_DIS_BORDER, BTN_DIS_TEXT, "Explain"),
                ID_YES if disabled => (BTN_DIS_BG, BTN_DIS_BORDER, BTN_DIS_TEXT, "Allow once"),
                ID_NO => (
                    if pressed { BTN_NO_BG_PRESS } else { BTN_NO_BG },
                    if focused { BTN_NO_FOCUS } else { BTN_NO_BORDER },
                    FG_TITLE,
                    "No",
                ),
                ID_EXPLAIN => (
                    if pressed { BTN_EXP_BG_PRESS } else { BTN_EXP_BG },
                    if focused { BTN_NO_FOCUS } else { BTN_EXP_BORDER },
                    FG_TEXT,
                    "Explain",
                ),
                ID_YES => (
                    if pressed { BTN_YES_BG_PRESS } else { BTN_YES_BG },
                    if focused { ACCENT_AMBER } else { BTN_YES_BORDER },
                    BTN_YES_TEXT,
                    "Allow once",
                ),
                _ => (BTN_EXP_BG, BTN_EXP_BORDER, FG_TEXT, ""),
            };

            FillRect(di.hdc, &di.rc_item, st.brush_bg);
            let radius = (8.0 * st.scale).round() as i32;
            let btn_font = if id == ID_EXPLAIN {
                st.font_ui
            } else {
                st.font_btn
            };
            draw_button_face(di.hdc, &di.rc_item, radius, bg, border, fg, label, btn_font);
        }
    }

    unsafe fn paint_decor(hwnd: HWND, st: &DialogState) {
        unsafe {
            let mut ps = core::mem::zeroed::<windows_sys::Win32::Graphics::Gdi::PAINTSTRUCT>();
            let hdc = windows_sys::Win32::Graphics::Gdi::BeginPaint(hwnd, &mut ps);
            if !hdc.is_null() {
                let mut client = RECT {
                    left: 0,
                    top: 0,
                    right: 0,
                    bottom: 0,
                };
                GetClientRect(hwnd, &mut client);
                FillRect(hdc, &client, st.brush_bg);

                let pill_r = (3.0 * st.scale).round() as i32;
                draw_round_rect(hdc, &st.accent_rect, pill_r, ACCENT_AMBER, ACCENT_AMBER);

                let card_r = (10.0 * st.scale).round() as i32;
                draw_round_rect(hdc, &st.card_rect, card_r, BG_CARD, BORDER_CARD);

                let drect = RECT {
                    left: st.card_rect.left,
                    top: st.divider_y,
                    right: st.card_rect.right,
                    bottom: st.divider_y + 1,
                };
                let dbrush = CreateSolidBrush(DIVIDER);
                FillRect(hdc, &drect, dbrush);
                DeleteObject(dbrush);
            }
            windows_sys::Win32::Graphics::Gdi::EndPaint(hwnd, &ps);
        }
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        unsafe {
            let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut DialogState;
            match msg {
                WM_PAINT => {
                    if !ptr.is_null() {
                        paint_decor(hwnd, &*ptr);
                        return 0;
                    }
                }
                WM_DRAWITEM => {
                    if !ptr.is_null() && lparam != 0 {
                        let di = &*(lparam as *const DrawItemStruct);
                        draw_button(&*ptr, di);
                        return 1;
                    }
                }
                WM_CTLCOLORSTATIC => {
                    if !ptr.is_null() {
                        let st = &*ptr;
                        let hdc = wparam as HDC;
                        let ctrl = lparam as HWND;
                        if ctrl == st.edit_cmd {
                            SetTextColor(hdc, FG_TITLE);
                            SetBkColor(hdc, BG_CARD);
                            return st.brush_card as LRESULT;
                        }
                        SetBkMode(hdc, TRANSPARENT as i32);
                        let color = if ctrl == st.hwnd_title {
                            FG_TITLE
                        } else if ctrl == st.hwnd_timer_lbl {
                            FG_MUTED
                        } else if st.hwnd_meta_labels.contains(&ctrl) {
                            FG_LABEL
                        } else {
                            FG_TEXT
                        };
                        SetTextColor(hdc, color);
                        return st.brush_bg as LRESULT;
                    }
                }
                WM_CTLCOLOREDIT => {
                    if !ptr.is_null() {
                        let st = &*ptr;
                        let hdc = wparam as HDC;
                        SetTextColor(hdc, FG_TITLE);
                        SetBkColor(hdc, BG_CARD);
                        return st.brush_card as LRESULT;
                    }
                }
                WM_TIMER => {
                    if !ptr.is_null() && wparam == TIMER_ID {
                        let st = &mut *ptr;
                        let elapsed = st.start.elapsed();
                        if !st.buttons_enabled && elapsed >= BUTTON_DELAY {
                            st.buttons_enabled = true;
                            EnableWindow(st.hwnd_no, 1);
                            EnableWindow(st.hwnd_exp, 1);
                            EnableWindow(st.hwnd_yes, 1);
                            InvalidateRect(st.hwnd_no, null(), 0);
                            InvalidateRect(st.hwnd_exp, null(), 0);
                            InvalidateRect(st.hwnd_yes, null(), 0);
                            SetFocus(st.hwnd_no);
                        }
                        if elapsed >= st.timeout {
                            st.decision = Decision::Timeout;
                            KillTimer(hwnd, TIMER_ID);
                            DestroyWindow(hwnd);
                            return 0;
                        }
                        let txt = if !st.buttons_enabled {
                            wide("Buttons unlock in 1 s  ·  Esc = No")
                        } else {
                            let rem = st.timeout.saturating_sub(elapsed).as_secs();
                            wide(&format!("Times out in {rem} s  ·  Enter / Esc = No"))
                        };
                        SetWindowTextW(st.hwnd_timer_lbl, txt.as_ptr());
                        return 0;
                    }
                }
                WM_COMMAND => {
                    if !ptr.is_null() {
                        let st = &mut *ptr;
                        let id = wparam & 0xFFFF;
                        let ready = st.buttons_enabled && st.start.elapsed() >= BUTTON_DELAY;
                        match id {
                            ID_YES if ready => {
                                st.decision = Decision::AllowOnce;
                                KillTimer(hwnd, TIMER_ID);
                                DestroyWindow(hwnd);
                                return 0;
                            }
                            ID_NO if ready => {
                                st.decision = Decision::Deny;
                                KillTimer(hwnd, TIMER_ID);
                                DestroyWindow(hwnd);
                                return 0;
                            }
                            ID_EXPLAIN if ready => {
                                st.decision = Decision::Explain;
                                KillTimer(hwnd, TIMER_ID);
                                DestroyWindow(hwnd);
                                return 0;
                            }
                            2 => {
                                st.decision = Decision::Deny;
                                KillTimer(hwnd, TIMER_ID);
                                DestroyWindow(hwnd);
                                return 0;
                            }
                            _ => {}
                        }
                    }
                }
                WM_CLOSE => {
                    if !ptr.is_null() {
                        (*ptr).decision = Decision::Deny;
                    }
                    KillTimer(hwnd, TIMER_ID);
                    DestroyWindow(hwnd);
                    return 0;
                }
                WM_DESTROY => {
                    PostQuitMessage(0);
                    return 0;
                }
                _ => {}
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
    }

    pub fn render_preview_bmp_win(info: &PromptInfo<'_>, out: &Path) -> Result<()> {
        unsafe {
            let scale = 2.0f32;
            let s = |v: i32| ((v as f32) * scale).round() as i32;
            let w = s(584);
            let caption_h = s(34);
            let body_h = s(326);
            let h = caption_h + body_h;

            let screen_dc = GetDC(null_mut());
            let mem_dc = CreateCompatibleDC(screen_dc);
            let mut bmi: BITMAPINFO = core::mem::zeroed();
            bmi.bmiHeader.biSize = core::mem::size_of::<BITMAPINFOHEADER>() as u32;
            bmi.bmiHeader.biWidth = w;
            bmi.bmiHeader.biHeight = -h;
            bmi.bmiHeader.biPlanes = 1;
            bmi.bmiHeader.biBitCount = 32;
            bmi.bmiHeader.biCompression = BI_RGB;

            let mut bits: *mut c_void = null_mut();
            let dib = CreateDIBSection(mem_dc, &bmi, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
            if dib.is_null() || bits.is_null() {
                DeleteDC(mem_dc);
                ReleaseDC(null_mut(), screen_dc);
                anyhow::bail!("CreateDIBSection failed");
            }
            let old_bmp = SelectObject(mem_dc, dib);

            let brush_bg = CreateSolidBrush(BG_WINDOW);
            let full = RECT { left: 0, top: 0, right: w, bottom: h };
            FillRect(mem_dc, &full, brush_bg);

            // Simulated dark DWM window border & caption bar
            let border_brush = CreateSolidBrush(BORDER_WIN);
            FillRect(mem_dc, &RECT { left: 0, top: 0, right: w, bottom: 2 }, border_brush);
            FillRect(mem_dc, &RECT { left: 0, top: h - 2, right: w, bottom: h }, border_brush);
            FillRect(mem_dc, &RECT { left: 0, top: 0, right: 2, bottom: h }, border_brush);
            FillRect(mem_dc, &RECT { left: w - 2, top: 0, right: w, bottom: h }, border_brush);
            DeleteObject(border_brush);

            let cap_div = CreateSolidBrush(DIVIDER);
            FillRect(
                mem_dc,
                &RECT { left: 2, top: caption_h, right: w - 2, bottom: caption_h + 1 },
                cap_div,
            );
            DeleteObject(cap_div);

            let font_cap = make_font(s(12), 400, "Segoe UI");
            let font_title = make_font(s(16), 600, "Segoe UI");
            let font_ui = make_font(s(13), 400, "Segoe UI");
            let font_btn = make_font(s(13), 600, "Segoe UI");
            let font_small = make_font(s(12), 400, "Segoe UI");
            let font_mono = make_font(s(13), 400, "Consolas");

            let draw_text = |text: &str, mut rc: RECT, color: COLORREF, font: HFONT, flags: u32| {
                SetBkMode(mem_dc, TRANSPARENT as i32);
                SetTextColor(mem_dc, color);
                let of = SelectObject(mem_dc, font);
                let wt = wide(text);
                DrawTextW(mem_dc, wt.as_ptr(), (wt.len() - 1) as i32, &mut rc, flags);
                SelectObject(mem_dc, of);
            };

            draw_text(
                "operguard · confirm command",
                RECT { left: s(16), top: 0, right: w - s(60), bottom: caption_h },
                FG_CAPTION,
                font_cap,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            );
            draw_text(
                "×",
                RECT { left: w - s(40), top: 0, right: w - s(8), bottom: caption_h },
                FG_LABEL,
                font_title,
                DT_CENTER | DT_VCENTER | DT_SINGLELINE,
            );

            let oy = caption_h;
            let pad = s(24);
            let inner_w = w - pad * 2;

            draw_round_rect(
                mem_dc,
                &RECT { left: pad, top: oy + s(22), right: pad + s(4), bottom: oy + s(44) },
                s(3),
                ACCENT_AMBER,
                ACCENT_AMBER,
            );
            draw_text(
                &format_risk_title(info.risk_reason),
                RECT { left: pad + s(14), top: oy + s(18), right: pad + inner_w, bottom: oy + s(48) },
                FG_TITLE,
                font_title,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE,
            );
            draw_text(
                "Reason",
                RECT { left: pad, top: oy + s(60), right: pad + s(64), bottom: oy + s(80) },
                FG_LABEL,
                font_small,
                DT_LEFT,
            );
            draw_text(
                info.reason,
                RECT { left: pad + s(70), top: oy + s(59), right: pad + inner_w, bottom: oy + s(98) },
                FG_TEXT,
                font_ui,
                DT_LEFT | DT_WORDBREAK,
            );
            draw_text(
                "Directory",
                RECT { left: pad, top: oy + s(104), right: pad + s(64), bottom: oy + s(124) },
                FG_LABEL,
                font_small,
                DT_LEFT,
            );
            draw_text(
                &info.cwd.display().to_string(),
                RECT { left: pad + s(70), top: oy + s(103), right: pad + inner_w, bottom: oy + s(126) },
                FG_TEXT,
                font_ui,
                DT_LEFT | DT_SINGLELINE,
            );
            draw_text(
                "Command",
                RECT { left: pad, top: oy + s(134), right: pad + inner_w, bottom: oy + s(152) },
                FG_LABEL,
                font_small,
                DT_LEFT,
            );

            let card = RECT {
                left: pad,
                top: oy + s(156),
                right: pad + inner_w,
                bottom: oy + s(232),
            };
            draw_round_rect(mem_dc, &card, s(10), BG_CARD, BORDER_CARD);
            draw_text(
                info.command,
                RECT {
                    left: card.left + s(14),
                    top: card.top + s(12),
                    right: card.right - s(14),
                    bottom: card.bottom - s(12),
                },
                FG_TITLE,
                font_mono,
                DT_LEFT | DT_WORDBREAK | DT_EDITCONTROL,
            );

            let dbrush = CreateSolidBrush(DIVIDER);
            FillRect(
                mem_dc,
                &RECT { left: card.left, top: oy + s(248), right: card.right, bottom: oy + s(250) },
                dbrush,
            );
            DeleteObject(dbrush);

            let btn_y = oy + s(262);
            let btn_h = s(34);
            let br = s(8);
            draw_button_face(
                mem_dc,
                &RECT { left: pad, top: btn_y, right: pad + s(112), bottom: btn_y + btn_h },
                br,
                BTN_NO_BG,
                BTN_NO_FOCUS,
                FG_TITLE,
                "No",
                font_btn,
            );
            draw_button_face(
                mem_dc,
                &RECT { left: pad + s(122), top: btn_y, right: pad + s(234), bottom: btn_y + btn_h },
                br,
                BTN_EXP_BG,
                BTN_EXP_BORDER,
                FG_TEXT,
                "Explain",
                font_ui,
            );
            draw_button_face(
                mem_dc,
                &RECT { left: pad + inner_w - s(128), top: btn_y, right: pad + inner_w, bottom: btn_y + btn_h },
                br,
                BTN_YES_BG,
                BTN_YES_BORDER,
                BTN_YES_TEXT,
                "Allow once",
                font_btn,
            );
            draw_text(
                &format!("Times out in {} s  ·  Enter / Esc = No", info.timeout_secs.clamp(10, 600)),
                RECT { left: pad, top: oy + s(304), right: pad + inner_w, bottom: oy + s(322) },
                FG_MUTED,
                font_small,
                DT_LEFT | DT_SINGLELINE,
            );

            let row_bytes = (w as usize) * 4;
            let pixel_bytes = row_bytes * (h as usize);
            let px = core::slice::from_raw_parts(bits as *const u8, pixel_bytes);

            let mut bmp = Vec::with_capacity(54 + pixel_bytes);
            let file_size = (54 + pixel_bytes) as u32;
            bmp.extend_from_slice(b"BM");
            bmp.extend_from_slice(&file_size.to_le_bytes());
            bmp.extend_from_slice(&0u32.to_le_bytes());
            bmp.extend_from_slice(&54u32.to_le_bytes());
            bmp.extend_from_slice(&40u32.to_le_bytes());
            bmp.extend_from_slice(&w.to_le_bytes());
            bmp.extend_from_slice(&(-h).to_le_bytes());
            bmp.extend_from_slice(&1u16.to_le_bytes());
            bmp.extend_from_slice(&32u16.to_le_bytes());
            bmp.extend_from_slice(&0u32.to_le_bytes());
            bmp.extend_from_slice(&(pixel_bytes as u32).to_le_bytes());
            bmp.extend_from_slice(&0u32.to_le_bytes());
            bmp.extend_from_slice(&0u32.to_le_bytes());
            bmp.extend_from_slice(&0u32.to_le_bytes());
            bmp.extend_from_slice(&0u32.to_le_bytes());
            bmp.extend_from_slice(px);

            if let Some(parent) = out.parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = fs::create_dir_all(parent);
                }
            }
            fs::write(out, &bmp).with_context(|| format!("failed to write {}", out.display()))?;

            SelectObject(mem_dc, old_bmp);
            DeleteObject(dib);
            DeleteDC(mem_dc);
            ReleaseDC(null_mut(), screen_dc);
            DeleteObject(font_cap);
            DeleteObject(font_title);
            DeleteObject(font_ui);
            DeleteObject(font_btn);
            DeleteObject(font_small);
            DeleteObject(font_mono);
            DeleteObject(brush_bg);
            Ok(())
        }
    }

    pub fn ask_owner_win(info: &PromptInfo<'_>) -> Decision {
        unsafe {
            enable_dpi_awareness();
            let scale = dpi_scale();
            let s = |v: i32| ((v as f32) * scale).round() as i32;

            let hinst = GetModuleHandleW(null());
            let class_name = wide("OperGuardRequestDialog");
            let brush_bg = CreateSolidBrush(BG_WINDOW);
            let brush_card = CreateSolidBrush(BG_CARD);

            let wc = WNDCLASSW {
                style: 0,
                lpfnWndProc: Some(wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinst,
                hIcon: null_mut(),
                hCursor: null_mut(),
                hbrBackground: brush_bg,
                lpszMenuName: null(),
                lpszClassName: class_name.as_ptr(),
            };
            RegisterClassW(&wc);

            let outer_w = s(600);
            let outer_h = s(366);
            let title = wide("operguard · confirm command");
            let hwnd = CreateWindowExW(
                WS_EX_TOPMOST | WS_EX_DLGMODALFRAME,
                class_name.as_ptr(),
                title.as_ptr(),
                WS_POPUP | WS_CAPTION | WS_SYSMENU,
                0,
                0,
                outer_w,
                outer_h,
                null_mut(),
                null_mut(),
                hinst,
                null(),
            );
            if hwnd.is_null() {
                DeleteObject(brush_bg);
                DeleteObject(brush_card);
                return Decision::Deny;
            }

            apply_dwm_dark(hwnd);

            let mut client = RECT {
                left: 0,
                top: 0,
                right: s(584),
                bottom: s(324),
            };
            GetClientRect(hwnd, &mut client);
            let cw = client.right - client.left;
            let pad = s(24);
            let inner_w = cw - pad * 2;

            let desired_ch = s(326);
            let frame_h = outer_h - (client.bottom - client.top);
            let final_w = outer_w;
            let final_h = desired_ch + frame_h;

            let mut work = RECT {
                left: 0,
                top: 0,
                right: 1280,
                bottom: 720,
            };
            let (wx, wy) = if SystemParametersInfoW(
                SPI_GETWORKAREA,
                0,
                (&mut work as *mut RECT).cast(),
                0,
            ) != 0
            {
                (
                    work.left + ((work.right - work.left) - final_w) / 2,
                    work.top + ((work.bottom - work.top) - final_h) / 2,
                )
            } else {
                (200, 160)
            };
            SetWindowPos(hwnd, null_mut(), wx, wy, final_w, final_h, SWP_NOZORDER);

            let font_title = make_font(s(16), 600, "Segoe UI");
            let font_ui = make_font(s(13), 400, "Segoe UI");
            let font_btn = make_font(s(13), 600, "Segoe UI");
            let font_small = make_font(s(12), 400, "Segoe UI");
            let font_mono = make_font(s(13), 400, "Consolas");

            let static_cls = wide("STATIC");
            let edit_cls = wide("EDIT");
            let btn_cls = wide("BUTTON");

            let mk_static = |text: &str, x: i32, y: i32, w: i32, h: i32, font: HFONT| -> HWND {
                let t = wide(text);
                let hw = CreateWindowExW(
                    0,
                    static_cls.as_ptr(),
                    t.as_ptr(),
                    WS_CHILD | WS_VISIBLE,
                    x,
                    y,
                    w,
                    h,
                    hwnd,
                    null_mut(),
                    hinst,
                    null(),
                );
                set_font(hw, font);
                hw
            };

            let accent_rect = RECT {
                left: pad,
                top: s(22),
                right: pad + s(4),
                bottom: s(44),
            };
            let title_text = format_risk_title(info.risk_reason);
            let hwnd_title = mk_static(
                &title_text,
                pad + s(14),
                s(20),
                inner_w - s(14),
                s(28),
                font_title,
            );

            let lbl_why = mk_static("Reason", pad, s(60), s(64), s(20), font_small);
            mk_static(
                info.reason,
                pad + s(70),
                s(59),
                inner_w - s(70),
                s(38),
                font_ui,
            );

            let lbl_cwd = mk_static("Directory", pad, s(104), s(64), s(20), font_small);
            mk_static(
                &info.cwd.display().to_string(),
                pad + s(70),
                s(103),
                inner_w - s(70),
                s(22),
                font_ui,
            );

            let lbl_cmd = mk_static("Command", pad, s(134), inner_w, s(18), font_small);

            let card_rect = RECT {
                left: pad,
                top: s(156),
                right: pad + inner_w,
                bottom: s(232),
            };
            let needs_scroll = info.command.lines().count() > 3 || info.command.chars().count() > 190;
            let mut edit_style = WS_CHILD
                | WS_VISIBLE
                | ES_MULTILINE as u32
                | ES_READONLY as u32
                | ES_AUTOVSCROLL as u32;
            if needs_scroll {
                edit_style |= WS_VSCROLL;
            }
            let cmd_pad_x = s(12);
            let cmd_pad_y = s(10);
            let cmd_text = wide(&info.command.replace('\n', "\r\n"));
            let edit_cmd = CreateWindowExW(
                0,
                edit_cls.as_ptr(),
                cmd_text.as_ptr(),
                edit_style,
                card_rect.left + cmd_pad_x,
                card_rect.top + cmd_pad_y,
                (card_rect.right - card_rect.left) - cmd_pad_x * 2,
                (card_rect.bottom - card_rect.top) - cmd_pad_y * 2,
                hwnd,
                null_mut(),
                hinst,
                null(),
            );
            set_font(edit_cmd, font_mono);

            let divider_y = s(248);
            let btn_y = s(262);
            let btn_h = s(34);

            let mk_btn = |id: usize, x: i32, w: i32, text: &str, font: HFONT| -> HWND {
                let t = wide(text);
                let hw = CreateWindowExW(
                    0,
                    btn_cls.as_ptr(),
                    t.as_ptr(),
                    WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW as u32,
                    x,
                    btn_y,
                    w,
                    btn_h,
                    hwnd,
                    id as HWND,
                    hinst,
                    null(),
                );
                set_font(hw, font);
                hw
            };

            let hwnd_no = mk_btn(ID_NO, pad, s(112), "No", font_btn);
            let hwnd_exp = mk_btn(ID_EXPLAIN, pad + s(122), s(112), "Explain", font_ui);
            let hwnd_yes = mk_btn(
                ID_YES,
                pad + inner_w - s(128),
                s(128),
                "Allow once",
                font_btn,
            );
            EnableWindow(hwnd_no, 0);
            EnableWindow(hwnd_exp, 0);
            EnableWindow(hwnd_yes, 0);

            let timeout_secs = info.timeout_secs.clamp(10, 600);
            let hwnd_timer_lbl = mk_static(
                "Buttons unlock in 1 s  ·  Esc = No",
                pad,
                s(304),
                inner_w,
                s(18),
                font_small,
            );

            let mut state = Box::new(DialogState {
                decision: Decision::Deny,
                start: Instant::now(),
                timeout: Duration::from_secs(timeout_secs),
                buttons_enabled: false,
                scale,
                card_rect,
                divider_y,
                accent_rect,
                hwnd_yes,
                hwnd_no,
                hwnd_exp,
                hwnd_title,
                hwnd_meta_labels: vec![lbl_why, lbl_cwd, lbl_cmd],
                hwnd_timer_lbl,
                edit_cmd,
                font_ui,
                font_btn,
                brush_bg,
                brush_card,
            });
            SetWindowLongPtrW(
                hwnd,
                GWLP_USERDATA,
                (&mut *state as *mut DialogState) as isize,
            );

            SetTimer(hwnd, TIMER_ID, 250, None);
            ShowWindow(hwnd, SW_SHOW);
            SetForegroundWindow(hwnd);

            let mut msg: MSG = core::mem::zeroed();
            while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                if msg.message == WM_KEYDOWN {
                    let vk = msg.wParam as usize;
                    if vk == 0x1B {
                        state.decision = Decision::Deny;
                        KillTimer(hwnd, TIMER_ID);
                        DestroyWindow(hwnd);
                        break;
                    }
                    let ready = state.buttons_enabled && state.start.elapsed() >= BUTTON_DELAY;
                    if vk == 0x09 {
                        if !ready {
                            continue;
                        }
                        let focused = GetFocus();
                        let next = if focused == state.hwnd_no {
                            state.hwnd_exp
                        } else if focused == state.hwnd_exp {
                            state.hwnd_yes
                        } else {
                            state.hwnd_no
                        };
                        SetFocus(next);
                        InvalidateRect(state.hwnd_no, null(), 0);
                        InvalidateRect(state.hwnd_exp, null(), 0);
                        InvalidateRect(state.hwnd_yes, null(), 0);
                        continue;
                    }
                    if vk == 0x0D {
                        if !ready {
                            continue;
                        }
                        let focused = GetFocus();
                        if focused == state.hwnd_yes {
                            state.decision = Decision::AllowOnce;
                        } else if focused == state.hwnd_exp {
                            state.decision = Decision::Explain;
                        } else {
                            state.decision = Decision::Deny;
                        }
                        KillTimer(hwnd, TIMER_ID);
                        DestroyWindow(hwnd);
                        break;
                    }
                }
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }

            let decision = state.decision;
            DeleteObject(font_title);
            DeleteObject(font_ui);
            DeleteObject(font_btn);
            DeleteObject(font_small);
            DeleteObject(font_mono);
            DeleteObject(brush_bg);
            DeleteObject(brush_card);
            decision
        }
    }
}
