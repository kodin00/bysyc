//! Identity Keys in the UI (ADR 0009): the warning when an account presents
//! another key than the one we pinned, and the window for comparing
//! fingerprints out of band.

use std::sync::{Arc, Mutex};

use eframe::egui;

use crate::crypto::fingerprint;
use crate::state::trust::Pin;
use crate::state::{ClientState, MainState, accept_identity, guard};
use crate::store::{Locked, Store};

/// Warnings shown at once; a guild whose Instance lost its keys could
/// otherwise fill the window.
const MAX_WARNINGS: usize = 3;

/// Whose Identity Keys the window lists.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IdentityScope {
    Account(i64),
    /// Everybody who can read a channel.
    Channel(i64),
}

/// `(account id, name, pin)`; no pin while we never saw a key.
type Row = (i64, String, Option<Pin>);

fn rows(m: &MainState, scope: IdentityScope) -> Vec<Row> {
    let ids = match scope {
        IdentityScope::Account(id) => vec![id],
        IdentityScope::Channel(ch) => m.channel_peer_ids(ch).unwrap_or_default(),
    };
    ids.into_iter()
        .map(|id| (id, m.account_name(id), m.trust.pin(id).cloned()))
        .collect()
}

/// Everyone the current selection concerns who presents another key: the
/// readers of the open channel, or all friends and requests.
fn changed(m: &MainState, channel: Option<i64>) -> Vec<Row> {
    let mut found = match channel {
        Some(ch) => rows(m, IdentityScope::Channel(ch)),
        None => m
            .friends
            .iter()
            .chain(&m.incoming_requests)
            .chain(&m.outgoing_requests)
            .flat_map(|a| rows(m, IdentityScope::Account(a.id)))
            .collect(),
    };
    found.retain(|(id, ..)| m.trust.is_blocked(*id));
    found
}

fn fingerprint_row(ui: &mut egui::Ui, label: &str, key: &str) {
    ui.horizontal_wrapped(|ui| {
        ui.weak(label);
        ui.add(
            egui::Label::new(egui::RichText::new(fingerprint(key)).monospace()).selectable(true),
        );
    });
}

/// Banners above the chat (`channel`) or the friends list (`None`).
pub fn warnings(
    ui: &mut egui::Ui,
    state: &Arc<Mutex<ClientState>>,
    store: &Arc<Mutex<Store>>,
    rt: &tokio::runtime::Handle,
    channel: Option<i64>,
) {
    let (found, own_mismatch, is_dm) = {
        let st = guard(state);
        let Some(m) = st.main() else { return };
        (
            changed(m, channel),
            m.own_key_mismatch,
            m.dms.iter().any(|d| Some(d.channel.id) == channel),
        )
    };
    if own_mismatch {
        ui.colored_label(
            egui::Color32::RED,
            "The server publishes another identity key for you than this app holds. New contacts \
             would encrypt to that key. Sign out and in again; if this stays, do not trust the \
             server.",
        );
    }
    for (id, name, pin) in found.iter().take(MAX_WARNINGS) {
        let Some((pin, presented)) = pin
            .as_ref()
            .and_then(|p| Some((p, p.presented.as_deref()?)))
        else {
            continue;
        };
        ui.push_id(("identity_warning", id), |ui| {
            ui.group(|ui| {
                ui.colored_label(
                    egui::Color32::YELLOW,
                    format!("{name}'s identity key changed."),
                );
                let effect = match (channel, is_dm) {
                    (None, _) | (Some(_), true) => {
                        "Messages and calls are stopped until you accept the new key."
                    }
                    (Some(_), false) => {
                        "They cannot read what you send here until you accept the new key."
                    }
                };
                ui.label(format!(
                    "Usually this means they reinstalled the app. It could also be someone else, \
                     or the server, posing as them: ask {name} for their fingerprint over another \
                     channel and compare it with the new one. {effect}"
                ));
                let before = if pin.verified {
                    "before (verified):"
                } else {
                    "before:"
                };
                fingerprint_row(ui, before, &pin.key);
                fingerprint_row(ui, "new:", presented);
                if ui.button("Accept new key").clicked() {
                    accept_identity(state, store, ui.ctx(), rt, *id, presented);
                }
            });
        });
    }
    if found.len() > MAX_WARNINGS {
        ui.weak(format!(
            "… and {} more with a changed identity key",
            found.len() - MAX_WARNINGS
        ));
    }
}

/// Fingerprints to compare out of band: ours and those of `open`.
pub fn identity_window(
    ctx: &egui::Context,
    state: &Arc<Mutex<ClientState>>,
    open: &mut Option<IdentityScope>,
) {
    let Some(scope) = *open else { return };
    let (own, rows) = {
        let st = guard(state);
        let Some(m) = st.main() else { return };
        (m.engine.as_ref().map(|e| e.identity_key()), rows(m, scope))
    };
    let mut keep = true;
    egui::Window::new("Identity keys")
        .id(egui::Id::unique("identity_window"))
        .open(&mut keep)
        .collapsible(false)
        .default_width(420.0)
        .show(ctx, |ui| {
            ui.label(
                "Compare these in person or over a channel you trust. If both of you see the same \
                 two fingerprints, nobody sits in between.",
            );
            ui.separator();
            ui.strong("You");
            match &own {
                Some(key) => fingerprint_row(ui, "", key),
                None => {
                    ui.weak("crypto engine unavailable");
                }
            }
            ui.separator();
            egui::ScrollArea::vertical()
                .max_height(320.0)
                .show(ui, |ui| {
                    if rows.is_empty() {
                        ui.weak("nobody else here");
                    }
                    for (id, name, pin) in &rows {
                        ui.strong(name.as_str());
                        let Some(pin) = pin else {
                            ui.weak("no identity key seen yet");
                            continue;
                        };
                        fingerprint_row(ui, "", &pin.key);
                        if let Some(new) = &pin.presented {
                            fingerprint_row(ui, "now presents:", new);
                            ui.colored_label(egui::Color32::YELLOW, "changed, not accepted");
                            continue;
                        }
                        let mut verified = pin.verified;
                        if ui
                            .checkbox(&mut verified, "verified: we compared fingerprints")
                            .changed()
                            && let Some(m) = guard(state).main_mut()
                        {
                            m.trust.set_verified(*id, &pin.key, verified);
                        }
                    }
                });
        });
    if !keep {
        *open = None;
    }
}

/// What a message row says in place of text that cannot be shown.
pub fn locked_text(why: Locked, is_mine: bool) -> &'static str {
    match why {
        Locked::WaitingForKey if is_mine => "[sent from another installation of yours]",
        Locked::WaitingForKey => "[waiting for the key to this message]",
        Locked::BeforeKey => "[sent before you were given the key]",
        Locked::Invalid => "[cannot be read: damaged, or not from the sender shown]",
    }
}

/// The explanation behind [`locked_text`].
pub fn locked_hint(why: Locked) -> &'static str {
    match why {
        Locked::WaitingForKey => {
            "It opens by itself once the sender's app has delivered the key. Messages from before \
             you joined, or from before you signed in on this device, never will: nobody shares \
             old keys."
        }
        Locked::BeforeKey => {
            "Members get the key from the point they join, not to earlier messages."
        }
        Locked::Invalid => {
            "It failed authentication: altered on the way, a copy of another message, or \
             attributed to the wrong account."
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sharing::tests::{BOB, DM, engine, world};

    /// All text a frame draws.
    fn drawn(ui: impl FnMut(&mut egui::Ui)) -> String {
        fn collect(shape: &egui::Shape, out: &mut String) {
            match shape {
                egui::Shape::Text(t) => {
                    out.push_str(t.galley.text());
                    out.push('\n');
                }
                egui::Shape::Vec(v) => v.iter().for_each(|s| collect(s, out)),
                _ => {}
            }
        }
        let mut out = String::new();
        let mut frame = egui::Context::default().run_ui(egui::RawInput::default(), ui);
        frame.textures_delta.clear();
        for clipped in &frame.shapes {
            collect(&clipped.shape, &mut out);
        }
        out
    }

    #[tokio::test]
    async fn a_changed_key_is_announced_with_both_fingerprints() {
        let (bob, new) = (engine(), engine().identity_key());
        let old = bob.identity_key();
        let (state, _) = world(&bob);
        let store = Arc::new(Mutex::new(
            Store::open(std::path::Path::new(":memory:")).unwrap(),
        ));
        let rt = tokio::runtime::Handle::current();
        let show = |channel| drawn(|ui| warnings(ui, &state, &store, &rt, channel));
        assert_eq!(show(Some(DM)), "");

        guard(&state).main_mut().unwrap().trust.observe(BOB, &new);
        for channel in [Some(DM), None] {
            let text = show(channel);
            assert!(text.contains("bob's identity key changed."), "{text}");
            assert!(text.contains(&fingerprint(&old)), "{text}");
            assert!(text.contains(&fingerprint(&new)), "{text}");
            assert!(text.contains("Accept new key"), "{text}");
        }
        assert_eq!(show(Some(DM + 1)), "", "another channel is not affected");
    }
}
