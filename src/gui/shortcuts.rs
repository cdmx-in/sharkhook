//! The app's own command shortcuts (not plain navigation or text-editing keys, which egui and `table` already
//! handle): a named list, changeable in a dialog, and kept for next time.

use std::{collections::HashMap, fs, io, path::Path};

use eframe::egui::{Context, Key, KeyboardShortcut, ModifierNames, Modifiers};

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Command {
    Help,
    GiveRepeater,
    GiveIntruder,
    FocusSearch,
    ForwardHeld,
    SendRepeater,
}

/// Screens a shortcut can be pressed on. Two commands only collide when one `Global`, or both the same.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Area {
    Global,
    Proxy,
    Repeater,
}

/// Its place in the file and in the dialog, its label, where it works, and what it starts as.
fn table() -> [(Command, &'static str, &'static str, Area, KeyboardShortcut); 6] {
    use Command::*;
    [
        (Help, "help", "Show help", Area::Global, KeyboardShortcut::new(Modifiers::NONE, Key::F1)),
        (
            GiveRepeater,
            "give_repeater",
            "Send to Repeater",
            Area::Proxy,
            KeyboardShortcut::new(Modifiers::COMMAND, Key::R),
        ),
        (
            GiveIntruder,
            "give_intruder",
            "Send to Intruder",
            Area::Proxy,
            KeyboardShortcut::new(Modifiers::COMMAND, Key::I),
        ),
        (FocusSearch, "focus_search", "Focus search", Area::Proxy, KeyboardShortcut::new(Modifiers::COMMAND, Key::F)),
        (
            ForwardHeld,
            "forward_held",
            "Forward what is held",
            Area::Proxy,
            KeyboardShortcut::new(Modifiers::COMMAND, Key::Enter),
        ),
        (
            SendRepeater,
            "send_repeater",
            "Send in Repeater",
            Area::Repeater,
            KeyboardShortcut::new(Modifiers::COMMAND, Key::Enter),
        ),
    ]
}

impl Command {
    pub const ALL: [Command; 6] = [
        Command::Help,
        Command::GiveRepeater,
        Command::GiveIntruder,
        Command::FocusSearch,
        Command::ForwardHeld,
        Command::SendRepeater,
    ];

    pub fn label(self) -> &'static str {
        table().into_iter().find(|c| c.0 == self).map_or("", |c| c.2)
    }

    pub fn default(self) -> KeyboardShortcut {
        table().into_iter().find(|c| c.0 == self).map_or(KeyboardShortcut::new(Modifiers::NONE, Key::F1), |c| c.4)
    }

    fn area(self) -> Area {
        table().into_iter().find(|c| c.0 == self).map_or(Area::Global, |c| c.3)
    }

    fn name(self) -> &'static str {
        table().into_iter().find(|c| c.0 == self).map_or("", |c| c.1)
    }

    fn by_name(name: &str) -> Option<Command> {
        table().into_iter().find(|c| c.1 == name).map(|c| c.0)
    }
}

/// Whether `ctrl` is held, on whichever side means "the app's own command key" for this platform, ignoring the
/// exact flag the backend set it with.
fn held(m: Modifiers) -> bool {
    m.ctrl || m.mac_cmd || m.command
}

fn same(a: KeyboardShortcut, b: KeyboardShortcut) -> bool {
    a.logical_key == b.logical_key
        && a.modifiers.alt == b.modifiers.alt
        && a.modifiers.shift == b.modifiers.shift
        && held(a.modifiers) == held(b.modifiers)
}

/// The changed shortcuts. A command not here still has its default.
pub struct Bindings {
    changed: HashMap<Command, KeyboardShortcut>,
}

impl Bindings {
    pub fn load(home: &Path) -> Bindings {
        let mut changed = HashMap::new();
        if let Ok(text) = fs::read_to_string(home.join("shortcuts")) {
            for line in text.lines() {
                let words: Vec<&str> = line.split_whitespace().collect();
                let [name, ctrl, shift, alt, key] = words[..] else { continue };
                let Some(cmd) = Command::by_name(name) else { continue };
                let Some(key) = Key::from_name(key) else { continue };
                let ctrl = ctrl == "1";
                let modifiers = Modifiers {
                    alt: alt == "1",
                    ctrl: ctrl && !cfg!(target_os = "macos"),
                    shift: shift == "1",
                    mac_cmd: ctrl && cfg!(target_os = "macos"),
                    command: ctrl,
                };
                changed.insert(cmd, KeyboardShortcut::new(modifiers, key));
            }
        }
        Bindings { changed }
    }

    pub fn save(&self, home: &Path) -> io::Result<()> {
        let lines: String = Command::ALL
            .into_iter()
            .filter_map(|cmd| self.changed.get(&cmd).map(|s| (cmd, s)))
            .map(|(cmd, s)| {
                let m = s.modifiers;
                format!("{} {} {} {} {}\n", cmd.name(), held(m) as u8, m.shift as u8, m.alt as u8, s.logical_key.name())
            })
            .collect();
        fs::write(home.join("shortcuts"), lines)
    }

    pub fn get(&self, cmd: Command) -> KeyboardShortcut {
        self.changed.get(&cmd).copied().unwrap_or_else(|| cmd.default())
    }

    /// What to show for `cmd`'s shortcut, such as "Ctrl+R".
    pub fn format(&self, cmd: Command) -> String {
        self.get(cmd).format(&ModifierNames::NAMES, cfg!(target_os = "macos"))
    }

    /// Sets `cmd` to `shortcut`, unless a command it could be pressed alongside already has it: that command is
    /// returned instead, and nothing changes.
    pub fn set(&mut self, cmd: Command, shortcut: KeyboardShortcut) -> Result<(), Command> {
        let clashes = |other: Command| {
            let overlaps = other.area() == Area::Global || cmd.area() == Area::Global || other.area() == cmd.area();
            overlaps && same(self.get(other), shortcut)
        };
        if let Some(other) = Command::ALL.into_iter().find(|&other| other != cmd && clashes(other)) {
            return Err(other);
        }
        self.changed.insert(cmd, shortcut);
        Ok(())
    }

    pub fn reset(&mut self, cmd: Command) {
        self.changed.remove(&cmd);
    }

    pub fn reset_all(&mut self) {
        self.changed.clear();
    }

    /// As `InputState::consume_shortcut`, but for `cmd`'s current shortcut.
    pub fn consume(&self, ctx: &Context, cmd: Command) -> bool {
        ctx.input_mut(|i| i.consume_shortcut(&self.get(cmd)))
    }
}

/// A lone modifier is held, not a key of its own: wait for what is pressed alongside it.
fn is_modifier(key: Key) -> bool {
    matches!(
        key,
        Key::ShiftLeft
            | Key::ShiftRight
            | Key::ControlLeft
            | Key::ControlRight
            | Key::AltLeft
            | Key::AltRight
            | Key::SuperLeft
            | Key::SuperRight
    )
}

/// The first key pressed that is not held just as a modifier, and not Escape (left for the dialog to close on, as
/// usual). Consumed so that nothing else also reacts to it while a new shortcut is being captured.
pub fn capture(ctx: &Context) -> Option<KeyboardShortcut> {
    ctx.input_mut(|i| {
        let mut found = None;
        i.events.retain(|e| {
            let eframe::egui::Event::Key { key, pressed: true, repeat: false, modifiers, .. } = e else { return true };
            if *key == Key::Escape || is_modifier(*key) {
                return true;
            }
            if found.is_none() {
                found = Some(KeyboardShortcut::new(*modifiers, *key));
            }
            false
        });
        found
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_changed_shortcut_is_used_and_a_collision_is_caught() {
        let dir = std::env::temp_dir().join(format!("sharkhook-shortcuts-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mut bindings = Bindings::load(&dir);
        assert_eq!(bindings.get(Command::Help), Command::Help.default());

        let moved = KeyboardShortcut::new(Modifiers::NONE, Key::F2);
        bindings.set(Command::Help, moved).unwrap();
        assert_eq!(bindings.get(Command::Help), moved);
        bindings.save(&dir).unwrap();
        assert_eq!(Bindings::load(&dir).get(Command::Help), moved);

        // Help is seen everywhere, so it cannot share a key with a Proxy command.
        let err = bindings.set(Command::GiveRepeater, moved).unwrap_err();
        assert_eq!(err, Command::Help);
        assert_eq!(bindings.get(Command::GiveRepeater), Command::GiveRepeater.default());

        // Proxy and Repeater are never on screen together, so the same key is fine for both.
        bindings.set(Command::SendRepeater, Command::GiveRepeater.default()).unwrap();
        bindings.reset(Command::Help);
        assert_eq!(bindings.get(Command::Help), Command::Help.default());

        fs::remove_dir_all(&dir).unwrap();
    }
}
