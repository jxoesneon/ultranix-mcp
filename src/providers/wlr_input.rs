//! Wayland-native input injection via `zwlr_virtual_pointer_v1`
//! (wlr-virtual-pointer-unstable-v1) + `zwp_virtual_keyboard_v1`
//! (virtual-keyboard-unstable-v1) - in-process, no external binaries.
//!
//! Connects to `$WAYLAND_DISPLAY`, binds `wl_seat` + `wl_output` (the latter
//! for layout geometry, needed by `motion_absolute`), creates one virtual
//! pointer and one virtual keyboard, and uploads an `xkbcommon`-compiled
//! keymap so key names resolve to evdev keycodes locally. Modifier state
//! is maintained explicitly: the `zwp_virtual_keyboard_v1` protocol only
//! carries it through `modifiers` requests, never by inference from key
//! events, so every modifier press/release is followed by one.
//!
//! A single persistent `Connection`/`EventQueue` is kept behind a `Mutex`;
//! every injection call flushes pending requests and performs one roundtrip
//! so the compositor has processed the batch before we return. Blocking
//! roundtrips always run inside `spawn_blocking`, off the async executor.
//!
//! `cursor_position` prefers `hyprctl` (live on Hyprland); the virtual
//! pointer protocol offers no read channel of its own.

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::os::fd::AsFd;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use wayland_client::protocol::{
    wl_keyboard, wl_output, wl_pointer, wl_registry,
    wl_seat::{self, WlSeat},
};
use wayland_client::{Connection, Dispatch, Proxy, QueueHandle, delegate_noop};
use wayland_protocols_misc::zwp_virtual_keyboard_v1::client::{
    zwp_virtual_keyboard_manager_v1::ZwpVirtualKeyboardManagerV1,
    zwp_virtual_keyboard_v1::{self, ZwpVirtualKeyboardV1},
};
use wayland_protocols_wlr::virtual_pointer::v1::client::{
    zwlr_virtual_pointer_manager_v1::ZwlrVirtualPointerManagerV1,
    zwlr_virtual_pointer_v1::ZwlrVirtualPointerV1,
};
use xkbcommon::xkb::{self, Keysym};

use crate::traits::InputProvider;

use super::common::{OutputInfo, hyprctl_cursorpos};

/// XKB keycodes are offset from evdev (Linux input-event) codes by 8.
const XKB_EVDEV_OFFSET: u32 = 8;
/// Axis value emitted per wheel step (libinput convention: one wheel
/// detent reports 15 units of axis motion).
const AXIS_VALUE_PER_STEP: f64 = 15.0;

/// In-process wlr virtual input backend.
///
/// One persistent Wayland connection guarded by a mutex; the provider is
/// `Send + Sync` and safe to share behind `Arc<dyn InputProvider>`.
pub struct WlrInput {
    inner: Arc<Mutex<Inner>>,
    /// Pinned `hyprctl` absolute path, when it was on `PATH` at
    /// construction - the `cursor_position` helper (S-1). Spawned under
    /// the scrubbed environment + timeout of [`crate::security::spawn`].
    hyprctl: Option<std::path::PathBuf>,
}

/// Compile-time contract: `InputProvider` requires `Send + Sync`.
const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<WlrInput>();
};

/// Everything behind the lock: the event queue (blocking roundtrips),
/// protocol state, and the locally-resolved keysym -> keycode table.
struct Inner {
    queue: wayland_client::EventQueue<State>,
    state: State,
    /// Monotonic epoch for protocol `time` args (ms since connect).
    started: Instant,
    /// Keysym raw value -> evdev keycode + level. Precomputed because
    /// `xkb::Keymap` is `!Send` and cannot live in the provider.
    keys: HashMap<u32, KeyBinding>,
    /// evdev code of `Shift_L`, cached for level-1 (shifted) keysyms.
    shift_evdev: Option<u32>,
    /// evdev code of each modifier key -> the XKB modifier mask to report
    /// via `modifiers` while it is held (precomputed against the session
    /// keymap, same `!Send` rationale as `keys`).
    mods: HashMap<u32, u32>,
    /// Modifier codes currently held *by us* (tracked across calls, so
    /// `key_control` down + a later `key_event` still compose).
    depressed: HashSet<u32>,
}

/// A resolved key: evdev keycode plus whether `Shift` must be held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct KeyBinding {
    evdev: u32,
    shifted: bool,
}

/// Per-connection protocol state, owned by the persistent `EventQueue`.
#[derive(Default)]
struct State {
    seat: Option<WlSeat>,
    ptr_mgr: Option<ZwlrVirtualPointerManagerV1>,
    kbd_mgr: Option<ZwpVirtualKeyboardManagerV1>,
    pointer: Option<ZwlrVirtualPointerV1>,
    keyboard: Option<ZwpVirtualKeyboardV1>,
    outputs: Vec<wl_output::WlOutput>,
    output_info: Vec<OutputInfo>,
}

// ---------------------------------------------------------------------------
// Dispatch impls
// ---------------------------------------------------------------------------

impl Dispatch<wl_registry::WlRegistry, ()> for State {
    fn event(
        state: &mut Self,
        registry: &wl_registry::WlRegistry,
        event: wl_registry::Event,
        _: &(),
        _: &Connection,
        qh: &QueueHandle<Self>,
    ) {
        if let wl_registry::Event::Global {
            name,
            interface,
            version,
        } = event
        {
            match interface.as_str() {
                "wl_seat" => {
                    if state.seat.is_none() {
                        state.seat = Some(registry.bind(name, version.min(7), qh, ()));
                    }
                }
                "wl_output" => {
                    let idx = state.output_info.len();
                    let out: wl_output::WlOutput = registry.bind(name, version.min(4), qh, idx);
                    state.outputs.push(out);
                    state.output_info.push(OutputInfo::default());
                }
                "zwlr_virtual_pointer_manager_v1" => {
                    state.ptr_mgr = Some(registry.bind(name, version.min(2), qh, ()));
                }
                "zwp_virtual_keyboard_manager_v1" => {
                    state.kbd_mgr = Some(registry.bind(name, version.min(1), qh, ()));
                }
                _ => {}
            }
        }
    }
}

impl Dispatch<wl_output::WlOutput, usize> for State {
    fn event(
        state: &mut Self,
        _: &wl_output::WlOutput,
        event: wl_output::Event,
        idx: &usize,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        let Some(info) = state.output_info.get_mut(*idx) else {
            return;
        };
        match event {
            wl_output::Event::Geometry { x, y, .. } => {
                info.x = x;
                info.y = y;
            }
            wl_output::Event::Mode {
                flags,
                width,
                height,
                ..
            } => {
                let current = flags
                    .into_result()
                    .map(|f| f.contains(wl_output::Mode::Current))
                    .unwrap_or(false);
                if current || info.width == 0 {
                    info.width = width;
                    info.height = height;
                }
            }
            _ => {}
        }
    }
}

// `delegate_noop!` panics (`unreachable!()`) if the object ever emits an
// event - and `wl_seat` emits `capabilities` on bind while
// `zwp_virtual_keyboard_v1` receives the compositor's `keymap` event.
// Those two get explicit swallow-everything `Dispatch` impls; the
// request-only interfaces keep `delegate_noop!`.
impl Dispatch<WlSeat, ()> for State {
    fn event(
        _: &mut Self,
        _: &WlSeat,
        _: wl_seat::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

impl Dispatch<ZwpVirtualKeyboardV1, ()> for State {
    fn event(
        _: &mut Self,
        _: &ZwpVirtualKeyboardV1,
        _: zwp_virtual_keyboard_v1::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

delegate_noop!(State: ZwlrVirtualPointerManagerV1);
delegate_noop!(State: ZwlrVirtualPointerV1);
delegate_noop!(State: ZwpVirtualKeyboardManagerV1);

// ---------------------------------------------------------------------------
// Name -> code mappings
// ---------------------------------------------------------------------------

/// evdev button code for a button name (`linux/input-event-codes.h`).
/// `InputProvider` callers pass "left" | "right" | "middle"; the extra
/// entries cover the common navigation buttons.
fn button_code(name: &str) -> Option<u32> {
    Some(match name.to_ascii_lowercase().as_str() {
        "left" | "lmb" => 0x110,     // BTN_LEFT
        "right" | "rmb" => 0x111,    // BTN_RIGHT
        "middle" | "mmb" => 0x112,   // BTN_MIDDLE
        "side" | "thumb" => 0x113,   // BTN_SIDE
        "extra" | "thumb2" => 0x114, // BTN_EXTRA
        "forward" | "fwd" => 0x115,  // BTN_FORWARD
        "back" => 0x116,             // BTN_BACK
        _ => return None,
    })
}

/// Resolve a key name to an XKB keysym.
///
/// Order: friendly alias -> exact keysym name -> case-insensitive keysym
/// name -> single printable character (Unicode codepoint -> keysym).
fn keysym_for_name(name: &str) -> Option<Keysym> {
    let alias = match name.to_ascii_lowercase().as_str() {
        "ctrl" | "control" | "ctl" | "lctrl" => "Control_L",
        "rctrl" => "Control_R",
        "shift" | "lshift" => "Shift_L",
        "rshift" => "Shift_R",
        "alt" | "lalt" => "Alt_L",
        "ralt" | "altgr" => "ISO_Level3_Shift",
        "super" | "win" | "cmd" | "meta" | "lsuper" => "Super_L",
        "rsuper" => "Super_R",
        "hyper" => "Hyper_L",
        "enter" | "ret" | "newline" => "Return",
        "esc" => "Escape",
        "spc" | "spacebar" => "space",
        "bksp" | "bs" => "BackSpace",
        "del" => "Delete",
        "ins" => "Insert",
        "pgup" | "pageup" => "Page_Up",
        "pgdn" | "pgdown" | "pagedown" => "Page_Down",
        "caps" | "capslock" => "Caps_Lock",
        "numlock" => "Num_Lock",
        "scrolllock" => "Scroll_Lock",
        "printscreen" | "prtsc" | "sysrq" => "Print",
        "break" => "Pause",
        _ => name,
    };
    let sym = xkb::keysym_from_name(alias, xkb::KEYSYM_NO_FLAGS);
    if sym.raw() != xkb::keysyms::KEY_NoSymbol {
        return Some(sym);
    }
    let sym = xkb::keysym_from_name(alias, xkb::KEYSYM_CASE_INSENSITIVE);
    if sym.raw() != xkb::keysyms::KEY_NoSymbol {
        return Some(sym);
    }
    let mut chars = alias.chars();
    if let (Some(c), None) = (chars.next(), chars.next()) {
        let sym = xkb::utf32_to_keysym(c as u32);
        if sym.raw() != xkb::keysyms::KEY_NoSymbol {
            return Some(sym);
        }
    }
    None
}

/// Keysym a literal `type_text` character should emit.
fn char_keysym(c: char) -> Keysym {
    match c {
        '\n' | '\r' => Keysym::new(xkb::keysyms::KEY_Return),
        '\t' => Keysym::new(xkb::keysyms::KEY_Tab),
        _ => xkb::utf32_to_keysym(c as u32),
    }
}

/// Compiled XKB keymap text plus precomputed keysym and modifier lookup tables.
type CompiledKeymap = (String, HashMap<u32, KeyBinding>, HashMap<u32, u32>);

/// Compile the session keymap (env defaults: `XKB_DEFAULT_RULES` etc.,
/// else libxkbcommon defaults) and return its text form plus the
/// keysym -> keybinding and modifier-keycode -> mask lookups.
fn build_keymap() -> Option<CompiledKeymap> {
    build_keymap_rmlvo("", "", "", "")
}

fn build_keymap_rmlvo(
    rules: &str,
    model: &str,
    layout: &str,
    variant: &str,
) -> Option<CompiledKeymap> {
    let ctx = xkb::Context::new(xkb::CONTEXT_NO_FLAGS);
    let keymap = xkb::Keymap::new_from_names(
        &ctx,
        rules,
        model,
        layout,
        variant,
        None,
        xkb::KEYMAP_COMPILE_NO_FLAGS,
    )?;
    let text = keymap.get_as_string(xkb::KEYMAP_FORMAT_TEXT_V1);
    if text.is_empty() {
        return None;
    }
    let keys = build_keycode_map(&keymap);
    let mods = build_modifier_map(&keymap, &keys);
    Some((text, keys, mods))
}

/// Map every keysym reachable at level 0 (unshifted) or level 1 (shifted)
/// to its evdev keycode. Level 0 wins when a keysym exists at both.
fn build_keycode_map(keymap: &xkb::Keymap) -> HashMap<u32, KeyBinding> {
    let mut map = HashMap::new();
    for level in [0u32, 1] {
        for raw in keymap.min_keycode().raw()..=keymap.max_keycode().raw() {
            let Some(evdev) = raw.checked_sub(XKB_EVDEV_OFFSET) else {
                continue;
            };
            let kc = xkb::Keycode::new(raw);
            for sym in keymap.key_get_syms_by_level(kc, 0, level) {
                map.entry(sym.raw()).or_insert(KeyBinding {
                    evdev,
                    shifted: level == 1,
                });
            }
        }
    }
    map
}

/// XKB modifier event-name convention: which modifier does a keysym name?
///
/// Modifier keysyms do not carry their bit position in the protocol; the
/// compositor decodes them through the *uploaded keymap's* modifier table
/// (`Mod1`..-5 are indexed positions, not fixed bits).
fn mod_name_for_keysym(raw: u32) -> Option<&'static str> {
    use xkb::keysyms::{self as K};
    Some(match raw {
        K::KEY_Shift_L | K::KEY_Shift_R => "Shift",
        K::KEY_Control_L | K::KEY_Control_R => "Control",
        K::KEY_Caps_Lock => "Lock",
        K::KEY_Alt_L | K::KEY_Alt_R | K::KEY_Meta_L | K::KEY_Meta_R => "Mod1",
        K::KEY_Num_Lock => "Mod2",
        K::KEY_Scroll_Lock => "Mod3",
        K::KEY_Super_L | K::KEY_Super_R | K::KEY_Hyper_L | K::KEY_Hyper_R => "Mod4",
        K::KEY_ISO_Level3_Shift | K::KEY_ISO_Level5_Shift | K::KEY_Mode_switch => "Mod5",
        _ => return None,
    })
}

/// evdev keycode of each modifier key in the keymap -> the XKB modifier
/// mask that keycode must report via `zwp_virtual_keyboard_v1.modifiers`
/// while held. Modifier state is only carried through explicit `modifiers`
/// requests - the compositor never infers it from key events.
fn build_modifier_map(keymap: &xkb::Keymap, keys: &HashMap<u32, KeyBinding>) -> HashMap<u32, u32> {
    let mut map = HashMap::new();
    for (sym_raw, binding) in keys {
        let Some(name) = mod_name_for_keysym(*sym_raw) else {
            continue;
        };
        let idx = keymap.mod_get_index(name);
        if idx != xkb::MOD_INVALID {
            map.entry(binding.evdev).or_insert(1u32 << idx);
        }
    }
    map
}

// ---------------------------------------------------------------------------
// Blocking protocol plumbing
// ---------------------------------------------------------------------------

/// Bounding box of all outputs in layout coordinates - the frame
/// `motion_absolute` maps `[0, x_extent] x [0, y_extent]` onto. Outputs
/// that never reported a mode (0×0) do not participate.
fn layout_box_of(outputs: &[OutputInfo]) -> Result<(i32, i32, i32, i32)> {
    let mut it = outputs.iter().filter(|o| o.width > 0 && o.height > 0);
    let first = it
        .next()
        .ok_or_else(|| anyhow!("compositor advertised no usable wl_output geometry"))?;
    let (mut x0, mut y0, mut x1, mut y1) = (
        first.x,
        first.y,
        first.x + first.width,
        first.y + first.height,
    );
    for o in it {
        x0 = x0.min(o.x);
        y0 = y0.min(o.y);
        x1 = x1.max(o.x + o.width);
        y1 = y1.max(o.y + o.height);
    }
    Ok((x0, y0, x1 - x0, y1 - y0))
}

/// Global `(x, y)` -> coordinates inside the layout box
/// `(bx, by, bw, bh)`, clamped so out-of-layout requests pin to the box
/// edge rather than exiting the `[0, extent]` frame.
fn to_box_local(x: i32, y: i32, bx: i32, by: i32, bw: i32, bh: i32) -> (u32, u32) {
    ((x - bx).clamp(0, bw) as u32, (y - by).clamp(0, bh) as u32)
}

impl Inner {
    /// Milliseconds since the provider connected - a monotonic,
    /// compositor-acceptable source for protocol `time` arguments.
    fn now_ms(&self) -> u32 {
        self.started.elapsed().as_millis().min(u128::from(u32::MAX)) as u32
    }

    /// Flush pending requests and block until the compositor has
    /// processed them (implicit `wl_display.sync`).
    fn sync(&mut self) -> Result<()> {
        self.queue.flush().context("wayland flush")?;
        self.queue
            .roundtrip(&mut self.state)
            .context("wayland roundtrip")?;
        Ok(())
    }

    fn pointer(&self) -> Result<ZwlrVirtualPointerV1> {
        self.state
            .pointer
            .clone()
            .ok_or_else(|| anyhow!("zwlr_virtual_pointer_v1 unavailable"))
    }

    fn keyboard(&self) -> Result<ZwpVirtualKeyboardV1> {
        self.state
            .keyboard
            .clone()
            .ok_or_else(|| anyhow!("zwp_virtual_keyboard_v1 unavailable"))
    }

    /// Bounding box of all outputs in layout coordinates - the frame
    /// `motion_absolute` maps `[0, x_extent] x [0, y_extent]` onto.
    fn layout_box(&self) -> Result<(i32, i32, i32, i32)> {
        layout_box_of(&self.state.output_info)
    }

    fn move_to(&mut self, x: i32, y: i32) -> Result<()> {
        let (bx, by, bw, bh) = self.layout_box()?;
        let (px, py) = to_box_local(x, y, bx, by, bw, bh);
        let ptr = self.pointer()?;
        // x_extent = layout box width maps px back to exactly `x`.
        ptr.motion_absolute(self.now_ms(), px, py, bw as u32, bh as u32);
        ptr.frame();
        self.sync()
    }

    fn emit_button(&mut self, button: &str, down: bool) -> Result<()> {
        let code = button_code(button).ok_or_else(|| anyhow!("unknown button name {button:?}"))?;
        let ptr = self.pointer()?;
        let state = if down {
            wl_pointer::ButtonState::Pressed
        } else {
            wl_pointer::ButtonState::Released
        };
        ptr.button(self.now_ms(), code, state);
        ptr.frame();
        self.sync()
    }

    fn click(&mut self, x: i32, y: i32, button: &str) -> Result<()> {
        // Validate before moving so a bad button name never moves the pointer.
        let code = button_code(button).ok_or_else(|| anyhow!("unknown button name {button:?}"))?;
        let (bx, by, bw, bh) = self.layout_box()?;
        let (px, py) = to_box_local(x, y, bx, by, bw, bh);
        let ptr = self.pointer()?;
        let t = self.now_ms();
        ptr.motion_absolute(t, px, py, bw as u32, bh as u32);
        ptr.button(t, code, wl_pointer::ButtonState::Pressed);
        ptr.button(t, code, wl_pointer::ButtonState::Released);
        ptr.frame();
        self.sync()
    }

    /// `dx`/`dy` are wheel steps; positive scrolls right / down.
    fn scroll(&mut self, dx: f64, dy: f64) -> Result<()> {
        if dx == 0.0 && dy == 0.0 {
            return Ok(());
        }
        let ptr = self.pointer()?;
        let t = self.now_ms();
        ptr.axis_source(wl_pointer::AxisSource::Wheel);
        for (axis, delta) in [
            (wl_pointer::Axis::VerticalScroll, dy),
            (wl_pointer::Axis::HorizontalScroll, dx),
        ] {
            if delta == 0.0 {
                continue;
            }
            if ptr.version() >= 2 {
                ptr.axis_discrete(t, axis, delta * AXIS_VALUE_PER_STEP, delta.round() as i32);
            }
            ptr.axis(t, axis, delta * AXIS_VALUE_PER_STEP);
        }
        ptr.frame();
        self.sync()
    }

    /// Press or release the key named `key`. Keysym names are resolved
    /// against the uploaded keymap; a keysym living at level 1 is wrapped
    /// in a `Shift_L` hold (shift down before, shift up after on release).
    fn key_event(&mut self, key: &str, down: bool) -> Result<()> {
        let sym = keysym_for_name(key).ok_or_else(|| anyhow!("unknown key name {key:?}"))?;
        self.emit_keysym(sym, down)
    }

    /// Track a pressed/released keycode in the local modifier state and,
    /// when a modifier actually changed, report the new mask to the
    /// compositor via `modifiers` - the only channel the
    /// `zwp_virtual_keyboard_v1` protocol has for modifier state.
    fn note_modifier(&mut self, code: u32, down: bool, kbd: &ZwpVirtualKeyboardV1) {
        if !self.mods.contains_key(&code) {
            return;
        }
        let changed = if down {
            self.depressed.insert(code)
        } else {
            self.depressed.remove(&code)
        };
        if !changed {
            return;
        }
        let mut mask = 0u32;
        for &c in &self.depressed {
            mask |= self.mods.get(&c).copied().unwrap_or(0);
        }
        kbd.modifiers(mask, 0, 0, 0);
    }

    fn emit_keysym(&mut self, sym: Keysym, down: bool) -> Result<()> {
        let binding = *self.keys.get(&sym.raw()).ok_or_else(|| {
            anyhow!(
                "keysym {:?} has no keycode in keymap",
                xkb::keysym_get_name(sym)
            )
        })?;
        let kbd = self.keyboard()?;
        let t = self.now_ms();
        let (press, release) = (
            wl_keyboard::KeyState::Pressed as u32,
            wl_keyboard::KeyState::Released as u32,
        );
        if binding.shifted {
            let shift = self
                .shift_evdev
                .ok_or_else(|| anyhow!("Shift_L has no keycode in keymap"))?;
            if down {
                kbd.key(t, shift, press);
                self.note_modifier(shift, true, &kbd);
                kbd.key(t, binding.evdev, press);
            } else {
                kbd.key(t, binding.evdev, release);
                kbd.key(t, shift, release);
                self.note_modifier(shift, false, &kbd);
            }
        } else {
            kbd.key(t, binding.evdev, if down { press } else { release });
            self.note_modifier(binding.evdev, down, &kbd);
        }
        self.sync()
    }

    /// Type a literal string. All characters are resolved to keycodes
    /// *before* any event is emitted so an unsupported character can never
    /// leave a half-typed string behind.
    fn type_text(&mut self, text: &str) -> Result<()> {
        let mut seq = Vec::with_capacity(text.len());
        for c in text.chars() {
            let sym = char_keysym(c);
            let binding = *self.keys.get(&sym.raw()).ok_or_else(|| {
                anyhow!(
                    "no keycode for {c:?} (keysym {})",
                    xkb::keysym_get_name(sym)
                )
            })?;
            seq.push(binding);
        }
        if seq.is_empty() {
            return Ok(());
        }
        // Fail before emitting if a shifted char could not be wrapped -
        // part of the no-partial-typing guarantee above.
        let shift = if seq.iter().any(|b| b.shifted) {
            Some(
                self.shift_evdev
                    .ok_or_else(|| anyhow!("Shift_L has no keycode in keymap"))?,
            )
        } else {
            None
        };
        let kbd = self.keyboard()?;
        let t = self.now_ms();
        let (press, release) = (
            wl_keyboard::KeyState::Pressed as u32,
            wl_keyboard::KeyState::Released as u32,
        );
        for b in seq {
            if b.shifted {
                let s = shift.expect("validated above");
                kbd.key(t, s, press);
                self.note_modifier(s, true, &kbd);
                kbd.key(t, b.evdev, press);
                kbd.key(t, b.evdev, release);
                kbd.key(t, s, release);
                self.note_modifier(s, false, &kbd);
            } else {
                kbd.key(t, b.evdev, press);
                self.note_modifier(b.evdev, true, &kbd);
                kbd.key(t, b.evdev, release);
                self.note_modifier(b.evdev, false, &kbd);
            }
        }
        self.sync()
    }
}

/// Upload a compiled keymap to the virtual keyboard via an anonymous
/// temp file (`format` = `wl_keyboard.keymap_format.xkb_v1` = 1).
fn upload_keymap(kbd: &ZwpVirtualKeyboardV1, text: &str) -> Result<()> {
    let mut file = tempfile::tempfile().context("create keymap file")?;
    file.write_all(text.as_bytes()).context("write keymap")?;
    file.write_all(&[0]).context("write keymap NUL")?;
    let size = (text.len() + 1) as u32;
    kbd.keymap(wl_keyboard::KeymapFormat::XkbV1 as u32, file.as_fd(), size);
    Ok(())
}

impl WlrInput {
    /// Probe the session: `WAYLAND_DISPLAY` must resolve and the compositor
    /// must advertise `zwlr_virtual_pointer_manager_v1`,
    /// `zwp_virtual_keyboard_manager_v1`, a `wl_seat` and at least one
    /// `wl_output` (needed to frame `motion_absolute`). `None` otherwise.
    pub fn new() -> Option<Self> {
        std::env::var_os("WAYLAND_DISPLAY")?;
        match Self::connect() {
            Ok(this) => Some(this),
            Err(e) => {
                tracing::debug!("wlr virtual input unavailable: {e:#}");
                None
            }
        }
    }

    /// Persistent connect + device creation + keymap upload.
    fn connect() -> Result<Self> {
        let conn = Connection::connect_to_env().context("connect to WAYLAND_DISPLAY")?;
        let mut queue = conn.new_event_queue();
        let qh = queue.handle();
        let mut state = State::default();
        conn.display().get_registry(&qh, ());
        queue.roundtrip(&mut state).context("registry roundtrip")?;

        if state.ptr_mgr.is_none() {
            bail!("zwlr_virtual_pointer_manager_v1 not advertised");
        }
        if state.kbd_mgr.is_none() {
            bail!("zwp_virtual_keyboard_manager_v1 not advertised");
        }
        let seat = state
            .seat
            .clone()
            .ok_or_else(|| anyhow!("wl_seat not advertised"))?;
        if state.outputs.is_empty() {
            bail!("no wl_output advertised");
        }

        state.pointer = Some(
            state
                .ptr_mgr
                .as_ref()
                .expect("checked above")
                .create_virtual_pointer(Some(&seat), &qh, ()),
        );
        let keyboard = state
            .kbd_mgr
            .as_ref()
            .expect("checked above")
            .create_virtual_keyboard(&seat, &qh, ());
        state.keyboard = Some(keyboard.clone());

        let (keymap_text, keys, mods) =
            build_keymap().ok_or_else(|| anyhow!("xkbcommon failed to compile session keymap"))?;
        let shift_evdev = keys.get(&xkb::keysyms::KEY_Shift_L).map(|b| b.evdev);
        upload_keymap(&keyboard, &keymap_text)?;

        // Second roundtrip: delivers wl_output geometry/mode events and
        // lets the compositor ack device creation + the keymap upload.
        queue
            .roundtrip(&mut state)
            .context("device init roundtrip")?;

        Ok(Self {
            inner: Arc::new(Mutex::new(Inner {
                queue,
                state,
                started: Instant::now(),
                keys,
                mods,
                depressed: HashSet::new(),
                shift_evdev,
            })),
            hyprctl: crate::security::whitelist::resolve_binaries()
                .get("hyprctl")
                .map(std::path::Path::to_path_buf),
        })
    }
}

// ---------------------------------------------------------------------------
// InputProvider
// ---------------------------------------------------------------------------

#[async_trait]
impl InputProvider for WlrInput {
    async fn mouse_move(&self, x: i32, y: i32) -> Result<()> {
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || inner.lock().expect("wlr input poisoned").move_to(x, y))
            .await
            .context("wlr input task")?
    }

    async fn mouse_click(&self, x: i32, y: i32, button: &str) -> Result<()> {
        let button = button.to_string();
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || {
            inner
                .lock()
                .expect("wlr input poisoned")
                .click(x, y, &button)
        })
        .await
        .context("wlr input task")?
    }

    async fn mouse_button(&self, button: &str, down: bool) -> Result<()> {
        let button = button.to_string();
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || {
            inner
                .lock()
                .expect("wlr input poisoned")
                .emit_button(&button, down)
        })
        .await
        .context("wlr input task")?
    }

    async fn scroll(&self, dx: f64, dy: f64) -> Result<()> {
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || {
            inner.lock().expect("wlr input poisoned").scroll(dx, dy)
        })
        .await
        .context("wlr input task")?
    }

    async fn key_event(&self, key: &str, down: bool) -> Result<()> {
        let key = key.to_string();
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || {
            inner
                .lock()
                .expect("wlr input poisoned")
                .key_event(&key, down)
        })
        .await
        .context("wlr input task")?
    }

    async fn type_text(&self, text: &str) -> Result<()> {
        let text = text.to_string();
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || {
            inner.lock().expect("wlr input poisoned").type_text(&text)
        })
        .await
        .context("wlr input task")?
    }

    async fn cursor_position(&self) -> Result<(i32, i32)> {
        match &self.hyprctl {
            Some(bin) => hyprctl_cursorpos(bin).await,
            None => Err(anyhow!("hyprctl unavailable (not pinned at startup)")),
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------
//
// SAFETY: these tests are structurally incapable of injecting input - none
// of them open a Wayland connection or dispatch a pointer/keyboard request.
// The only `new()` test removes WAYLAND_DISPLAY first, so it exits through
// the early-`None` path before any socket is touched.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn button_code_maps_mouse_buttons() {
        assert_eq!(button_code("left"), Some(0x110));
        assert_eq!(button_code("right"), Some(0x111));
        assert_eq!(button_code("middle"), Some(0x112));
        assert_eq!(button_code("LEFT"), Some(0x110)); // case-insensitive
        assert_eq!(button_code("back"), Some(0x116));
        assert_eq!(button_code("forward"), Some(0x115));
    }

    #[test]
    fn button_code_rejects_unknown() {
        assert_eq!(button_code("primary"), None);
        assert_eq!(button_code(""), None);
    }

    #[test]
    fn keysym_for_name_resolves_named_keys() {
        assert_eq!(
            keysym_for_name("Return").map(Keysym::raw),
            Some(xkb::keysyms::KEY_Return)
        );
        assert_eq!(
            keysym_for_name("F5").map(Keysym::raw),
            Some(xkb::keysyms::KEY_F5)
        );
        assert_eq!(
            keysym_for_name("page_up").map(Keysym::raw),
            Some(xkb::keysyms::KEY_Page_Up)
        );
        assert_eq!(
            keysym_for_name("kp_5").map(Keysym::raw),
            Some(xkb::keysyms::KEY_KP_5)
        );
    }

    #[test]
    fn keysym_for_name_resolves_aliases() {
        assert_eq!(
            keysym_for_name("ctrl").map(Keysym::raw),
            Some(xkb::keysyms::KEY_Control_L)
        );
        assert_eq!(
            keysym_for_name("ret").map(Keysym::raw),
            Some(xkb::keysyms::KEY_Return)
        );
        assert_eq!(
            keysym_for_name("super").map(Keysym::raw),
            Some(xkb::keysyms::KEY_Super_L)
        );
        assert_eq!(
            keysym_for_name("esc").map(Keysym::raw),
            Some(xkb::keysyms::KEY_Escape)
        );
    }

    #[test]
    fn keysym_for_name_resolves_single_chars() {
        assert_eq!(
            keysym_for_name("a").map(Keysym::raw),
            Some(xkb::keysyms::KEY_a)
        );
        assert_eq!(
            keysym_for_name("A").map(Keysym::raw),
            Some(xkb::keysyms::KEY_A)
        );
        assert_eq!(
            keysym_for_name(";").map(Keysym::raw),
            Some(xkb::keysyms::KEY_semicolon)
        );
    }

    #[test]
    fn keysym_for_name_rejects_garbage() {
        assert_eq!(keysym_for_name("definitely-not-a-keysym"), None);
        assert_eq!(keysym_for_name(""), None);
    }

    #[test]
    fn char_keysym_maps_controls_to_keys() {
        assert_eq!(char_keysym('\n').raw(), xkb::keysyms::KEY_Return);
        assert_eq!(char_keysym('\r').raw(), xkb::keysyms::KEY_Return);
        assert_eq!(char_keysym('\t').raw(), xkb::keysyms::KEY_Tab);
        assert_eq!(char_keysym('x').raw(), xkb::keysyms::KEY_x);
    }

    #[test]
    fn keymap_builds_text_and_keycode_map() {
        // Pinned RMLVO so the assertion set is deterministic.
        let (text, keys, _mods) = build_keymap_rmlvo("evdev", "pc105", "us", "")
            .expect("libxkbcommon must compile evdev/pc105/us");
        assert!(text.contains("xkb_keymap"));

        let a = keys.get(&xkb::keysyms::KEY_a).expect("us keymap has 'a'");
        assert!(!a.shifted);
        let big_a = keys.get(&xkb::keysyms::KEY_A).expect("us keymap has 'A'");
        assert!(big_a.shifted);
        // Same physical key, different level -> same evdev code.
        assert_eq!(a.evdev, big_a.evdev);

        let shift = keys
            .get(&xkb::keysyms::KEY_Shift_L)
            .expect("us keymap has Shift_L");
        assert!(!shift.shifted);
        let ret = keys
            .get(&xkb::keysyms::KEY_Return)
            .expect("us keymap has Return");
        assert!(!ret.shifted);
    }

    #[test]
    fn keycode_map_prefers_unshifted_level() {
        // '1' is level 0 on AE01; '!' is level 1 on the same key.
        let (_text, keys, _mods) = build_keymap_rmlvo("evdev", "pc105", "us", "").unwrap();
        assert!(!keys[&xkb::keysyms::KEY_1].shifted);
        assert!(keys[&xkb::keysyms::KEY_exclam].shifted);
        assert_eq!(
            keys[&xkb::keysyms::KEY_1].evdev,
            keys[&xkb::keysyms::KEY_exclam].evdev
        );
    }

    #[test]
    fn parse_cursorpos_json_and_pair() {
        use crate::providers::common::parse_cursorpos;
        assert_eq!(parse_cursorpos("{\"x\":1017,\"y\":664}"), Some((1017, 664)));
        assert_eq!(parse_cursorpos("1234, 567"), Some((1234, 567)));
        assert_eq!(parse_cursorpos("garbage"), None);
    }

    // ---- alias-table coverage (every arm is a line) --------------------

    #[test]
    fn button_code_covers_all_aliases() {
        assert_eq!(button_code("lmb"), Some(0x110));
        assert_eq!(button_code("rmb"), Some(0x111));
        assert_eq!(button_code("mmb"), Some(0x112));
        assert_eq!(button_code("thumb"), Some(0x113));
        assert_eq!(button_code("thumb2"), Some(0x114));
        assert_eq!(button_code("fwd"), Some(0x115));
        assert_eq!(button_code("extra"), Some(0x114));
        assert_eq!(button_code("side"), Some(0x113));
    }

    #[test]
    fn keysym_for_name_covers_modifier_aliases() {
        let raw = |n: &str| keysym_for_name(n).map(Keysym::raw);
        assert_eq!(raw("control"), Some(xkb::keysyms::KEY_Control_L));
        assert_eq!(raw("ctl"), Some(xkb::keysyms::KEY_Control_L));
        assert_eq!(raw("lctrl"), Some(xkb::keysyms::KEY_Control_L));
        assert_eq!(raw("rctrl"), Some(xkb::keysyms::KEY_Control_R));
        assert_eq!(raw("shift"), Some(xkb::keysyms::KEY_Shift_L));
        assert_eq!(raw("lshift"), Some(xkb::keysyms::KEY_Shift_L));
        assert_eq!(raw("rshift"), Some(xkb::keysyms::KEY_Shift_R));
        assert_eq!(raw("alt"), Some(xkb::keysyms::KEY_Alt_L));
        assert_eq!(raw("lalt"), Some(xkb::keysyms::KEY_Alt_L));
        assert_eq!(raw("ralt"), Some(xkb::keysyms::KEY_ISO_Level3_Shift));
        assert_eq!(raw("altgr"), Some(xkb::keysyms::KEY_ISO_Level3_Shift));
        assert_eq!(raw("win"), Some(xkb::keysyms::KEY_Super_L));
        assert_eq!(raw("cmd"), Some(xkb::keysyms::KEY_Super_L));
        assert_eq!(raw("meta"), Some(xkb::keysyms::KEY_Super_L));
        assert_eq!(raw("lsuper"), Some(xkb::keysyms::KEY_Super_L));
        assert_eq!(raw("rsuper"), Some(xkb::keysyms::KEY_Super_R));
        assert_eq!(raw("hyper"), Some(xkb::keysyms::KEY_Hyper_L));
    }

    #[test]
    fn keysym_for_name_covers_editing_and_nav_aliases() {
        let raw = |n: &str| keysym_for_name(n).map(Keysym::raw);
        assert_eq!(raw("enter"), Some(xkb::keysyms::KEY_Return));
        assert_eq!(raw("newline"), Some(xkb::keysyms::KEY_Return));
        assert_eq!(raw("spc"), Some(xkb::keysyms::KEY_space));
        assert_eq!(raw("spacebar"), Some(xkb::keysyms::KEY_space));
        assert_eq!(raw("bksp"), Some(xkb::keysyms::KEY_BackSpace));
        assert_eq!(raw("bs"), Some(xkb::keysyms::KEY_BackSpace));
        assert_eq!(raw("del"), Some(xkb::keysyms::KEY_Delete));
        assert_eq!(raw("ins"), Some(xkb::keysyms::KEY_Insert));
        assert_eq!(raw("pgup"), Some(xkb::keysyms::KEY_Page_Up));
        assert_eq!(raw("pgdn"), Some(xkb::keysyms::KEY_Page_Down));
        assert_eq!(raw("pagedown"), Some(xkb::keysyms::KEY_Page_Down));
        assert_eq!(raw("caps"), Some(xkb::keysyms::KEY_Caps_Lock));
        assert_eq!(raw("capslock"), Some(xkb::keysyms::KEY_Caps_Lock));
        assert_eq!(raw("numlock"), Some(xkb::keysyms::KEY_Num_Lock));
        assert_eq!(raw("scrolllock"), Some(xkb::keysyms::KEY_Scroll_Lock));
        assert_eq!(raw("printscreen"), Some(xkb::keysyms::KEY_Print));
        assert_eq!(raw("prtsc"), Some(xkb::keysyms::KEY_Print));
        assert_eq!(raw("sysrq"), Some(xkb::keysyms::KEY_Print));
        assert_eq!(raw("break"), Some(xkb::keysyms::KEY_Pause));
    }

    #[test]
    fn keysym_for_name_unicode_single_char() {
        // A single non-ASCII character resolves via utf32_to_keysym.
        let sym = keysym_for_name("é").expect("é is a real keysym");
        assert_ne!(sym.raw(), xkb::keysyms::KEY_NoSymbol);
        assert_eq!(sym.raw(), xkb::utf32_to_keysym('é' as u32).raw());
    }

    #[test]
    fn char_keysym_passes_through_unicode() {
        // Non-ASCII chars map through utf32_to_keysym (no keymap at this
        // level - the lookup happens later against the uploaded keymap).
        assert_eq!(
            char_keysym('€').raw(),
            xkb::utf32_to_keysym('€' as u32).raw()
        );
        assert_ne!(char_keysym('€').raw(), xkb::keysyms::KEY_NoSymbol);
    }

    #[test]
    fn build_keymap_env_defaults_compile() {
        // The env-driven wrapper compiles *some* keymap on any machine
        // with a working libxkbcommon (XKB_DEFAULT_* may legitimately
        // select a non-us layout, so only structural properties hold).
        let (text, keys, mods) = build_keymap().expect("default keymap compiles");
        assert!(text.contains("xkb_keymap"));
        // Every standard layout binds Escape at level 0.
        let esc = keys
            .get(&xkb::keysyms::KEY_Escape)
            .expect("keymap binds Escape");
        assert!(!esc.shifted);
        // The canonical modifiers are present with real masks - this is
        // what `modifiers` requests are built from.
        for name_sym in [
            xkb::keysyms::KEY_Shift_L,
            xkb::keysyms::KEY_Control_L,
            xkb::keysyms::KEY_Alt_L,
            xkb::keysyms::KEY_Super_L,
        ] {
            let evdev = keys.get(&name_sym).expect("modifier key in keymap").evdev;
            let mask = mods.get(&evdev).expect("modifier mask precomputed");
            assert_ne!(*mask, 0);
        }
    }

    #[test]
    fn modifier_map_covers_the_canonical_modifiers() {
        let (_text, keys, mods) = build_keymap_rmlvo("evdev", "pc105", "us", "").unwrap();
        // Each canonical modifier key get a distinct nonzero mask...
        let mask_of = |sym| {
            let evdev = keys.get(&sym).expect("modifier key in evdev keymap").evdev;
            mods.get(&evdev).copied().expect("modifier has a mask")
        };
        let shift = mask_of(xkb::keysyms::KEY_Shift_L);
        let ctrl = mask_of(xkb::keysyms::KEY_Control_L);
        let alt = mask_of(xkb::keysyms::KEY_Alt_L);
        let superef = mask_of(xkb::keysyms::KEY_Super_L);
        assert_ne!(shift, 0);
        assert_ne!(ctrl, 0);
        assert_ne!(alt, 0);
        assert_ne!(superef, 0);
        assert_ne!(shift, ctrl);
        assert_ne!(shift, alt);
        assert_ne!(ctrl, alt);
        // ...left and right 'shift' agree (same modifier, 2 keycodes).
        assert_eq!(shift, mask_of(xkb::keysyms::KEY_Shift_R));
        // Plain keys never receive a mask entry...
        assert!(!mods.contains_key(&keys[&xkb::keysyms::KEY_a].evdev));
        // ...and the name translation only knows modifiers.
        assert_eq!(
            mod_name_for_keysym(xkb::keysyms::KEY_Shift_L),
            Some("Shift")
        );
        assert_eq!(mod_name_for_keysym(xkb::keysyms::KEY_Super_L), Some("Mod4"));
        assert_eq!(mod_name_for_keysym(xkb::keysyms::KEY_a), None);
    }

    // ---- layout geometry ------------------------------------------------

    #[test]
    fn layout_box_of_merges_outputs() {
        let o = |x, y, w, h| OutputInfo {
            x,
            y,
            width: w,
            height: h,
            ..OutputInfo::default()
        };
        // Single output.
        assert_eq!(
            layout_box_of(&[o(0, 0, 1920, 1080)]).unwrap(),
            (0, 0, 1920, 1080)
        );
        // Side-by-side + one offset upward -> bounding box of the union
        // (y spans -300..1140 -> height 1440).
        assert_eq!(
            layout_box_of(&[o(0, 0, 1920, 1080), o(1920, -300, 2560, 1440)]).unwrap(),
            (0, -300, 4480, 1440)
        );
        // Outputs without a mode (0×0) are ignored entirely.
        assert_eq!(
            layout_box_of(&[o(0, 0, 0, 0), o(10, 20, 100, 50)]).unwrap(),
            (10, 20, 100, 50)
        );
        // Nothing usable -> error (pointer framing has no extent).
        assert!(layout_box_of(&[]).is_err());
        assert!(layout_box_of(&[o(0, 0, 0, 0)]).is_err());
    }

    #[test]
    fn to_box_local_clamps_into_extent() {
        // Inside the box -> offset from its origin.
        assert_eq!(to_box_local(100, 200, 10, 20, 1000, 500), (90, 180));
        // Left/above the box -> 0; right/below -> extent.
        assert_eq!(to_box_local(-5, -5, 10, 20, 1000, 500), (0, 0));
        assert_eq!(to_box_local(5000, 9000, 10, 20, 1000, 500), (1000, 500));
        // Exactly on the box edge.
        assert_eq!(to_box_local(10, 20, 10, 20, 1000, 500), (0, 0));
    }

    #[test]
    fn new_is_none_without_wayland_display() {
        // SAFETY: test-only env mutation. No other test in this crate reads
        // WAYLAND_DISPLAY concurrently (live compositor tests are #[ignore]d),
        // and the variable is restored before returning.
        let saved = std::env::var_os("WAYLAND_DISPLAY");
        unsafe { std::env::remove_var("WAYLAND_DISPLAY") };
        assert!(WlrInput::new().is_none());
        if let Some(v) = saved {
            unsafe { std::env::set_var("WAYLAND_DISPLAY", v) };
        }
    }
}
