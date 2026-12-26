//! Login / registration view.
//!
//! Submitting — the button, or Enter in the last field (Enter in the
//! earlier fields advances focus to the next one) — hands the form to
//! [`Sessions::sign_in`](crate::session::Sessions::sign_in) on the tokio
//! runtime, which reports progress and failures through the shared state.
//! The UI thread never blocks.

use eframe::egui;

use crate::accounts::{normalize_instance, sends_in_clear};
use crate::app::BysycApp;
use crate::session::{Credentials, MIN_PASSWORD_CHARS};
use crate::state::{Phase, guard};

/// Local (view-lifetime) input fields.
pub struct LoginView {
    pub server_url: String,
    pub username: String,
    pub password: String,
    pub invite_code: String,
    pub register: bool,
    /// The unencrypted Instance the person agreed to sign in to. Typing
    /// another URL asks again.
    pub clear_accepted: Option<String>,
}

impl LoginView {
    pub fn new(default_url: Option<String>) -> Self {
        LoginView {
            server_url: default_url.unwrap_or_else(|| "http://127.0.0.1:8080".into()),
            username: String::new(),
            password: String::new(),
            invite_code: String::new(),
            register: false,
            clear_accepted: None,
        }
    }

    /// The Instance in the URL field, if signing in to it would send the
    /// password over the network unencrypted.
    fn clear_instance(&self) -> Option<String> {
        normalize_instance(&self.server_url)
            .ok()
            .filter(|url| sends_in_clear(url))
    }

    fn password_too_short(&self) -> bool {
        self.register && self.password.chars().count() < MIN_PASSWORD_CHARS
    }

    /// The form, ready to send, or what is wrong with it.
    fn credentials(&self) -> Result<Credentials, String> {
        let username = self.username.trim();
        let invite_code = self.invite_code.trim();
        if self.server_url.trim().is_empty()
            || username.is_empty()
            || self.password.is_empty()
            || (self.register && invite_code.is_empty())
        {
            return Err("fill in every field".into());
        }
        let instance = normalize_instance(&self.server_url)?;
        if self.password_too_short() {
            return Err(format!(
                "the password needs at least {MIN_PASSWORD_CHARS} characters"
            ));
        }
        if sends_in_clear(&instance) && self.clear_accepted.as_ref() != Some(&instance) {
            return Err(
                "this Instance URL is not encrypted — use https://, or confirm below".into(),
            );
        }
        Ok(Credentials {
            instance,
            username: username.to_string(),
            password: self.password.clone(),
            invite_code: self.register.then(|| invite_code.to_string()),
        })
    }
}

/// Enter was pressed in `response`'s field: singleline edits surrender
/// focus on Enter, so `lost_focus` is true on exactly that frame.
fn enter_pressed(ui: &egui::Ui, response: &egui::Response) -> bool {
    response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))
}

pub fn show(app: &mut BysycApp, ui: &mut egui::Ui) {
    let BysycApp {
        state,
        sessions,
        rt,
        login,
        ..
    } = app;

    egui::CentralPanel::default().show(ui, |ui| {
        let (status, error) = {
            let st = guard(state);
            (
                match &st.phase {
                    Phase::Connecting(s) => Some(s.clone()),
                    _ => None,
                },
                st.login_error.clone(),
            )
        };
        let busy = status.is_some();

        ui.add_space(32.0);
        ui.heading("bysyc");
        ui.weak("self-hosted, end-to-end encrypted chat");
        ui.add_space(16.0);

        ui.horizontal(|ui| {
            ui.selectable_value(&mut login.register, false, "Login");
            ui.selectable_value(&mut login.register, true, "Register");
        });
        ui.add_space(8.0);

        // Stable ids: Enter in a field focuses the next one by id.
        let id_server = ui.make_persistent_id("login_server_url");
        let id_username = ui.make_persistent_id("login_username");
        let id_password = ui.make_persistent_id("login_password");
        let id_invite = ui.make_persistent_id("login_invite_code");

        let mut submit_form = false;

        egui::Grid::new("login_grid")
            .num_columns(2)
            .spacing([8.0, 6.0])
            .show(ui, |ui| {
                ui.label("Instance URL");
                let url = ui.add(
                    egui::TextEdit::singleline(&mut login.server_url)
                        .id(id_server)
                        .hint_text("http://127.0.0.1:8080"),
                );
                if enter_pressed(ui, &url) {
                    ui.memory_mut(|mem| mem.request_focus(id_username));
                }
                ui.end_row();

                ui.label("Username");
                let username =
                    ui.add(egui::TextEdit::singleline(&mut login.username).id(id_username));
                if enter_pressed(ui, &username) {
                    ui.memory_mut(|mem| mem.request_focus(id_password));
                }
                ui.end_row();

                ui.label("Password");
                let password = ui.add(
                    egui::TextEdit::singleline(&mut login.password)
                        .id(id_password)
                        .password(true),
                );
                // Login: the password is the last field, Enter signs in.
                // Register: Enter advances to the invite code.
                if enter_pressed(ui, &password) {
                    if login.register {
                        ui.memory_mut(|mem| mem.request_focus(id_invite));
                    } else {
                        submit_form = true;
                    }
                }
                ui.end_row();

                if login.register {
                    ui.label("Invite code");
                    let invite =
                        ui.add(egui::TextEdit::singleline(&mut login.invite_code).id(id_invite));
                    if enter_pressed(ui, &invite) {
                        submit_form = true;
                    }
                    ui.end_row();
                }
            });

        if login.password_too_short() && !login.password.is_empty() {
            ui.weak(format!(
                "Choose a password of at least {MIN_PASSWORD_CHARS} characters."
            ));
        }
        if let Some(instance) = login.clear_instance() {
            ui.add_space(8.0);
            ui.colored_label(
                egui::Color32::ORANGE,
                "This Instance URL starts with http://. Your password and session would cross \
                 the network unencrypted, readable by anyone in between.",
            );
            let mut accepted = login.clear_accepted.as_ref() == Some(&instance);
            if ui
                .checkbox(&mut accepted, "I understand, sign in without encryption")
                .changed()
            {
                login.clear_accepted = accepted.then_some(instance);
            }
        }

        ui.add_space(12.0);
        let submit_label = if login.register {
            "Create account"
        } else {
            "Sign in"
        };
        let form = login.credentials();
        let clicked = ui
            .add_enabled(!busy && form.is_ok(), egui::Button::new(submit_label))
            .clicked();

        if let Some(s) = &status {
            ui.add_space(8.0);
            ui.spinner();
            ui.weak(s);
            // A saved session stays saved; this only frees the form.
            if ui.button("Cancel").clicked() {
                guard(state).sign_out_local("");
            }
        }
        if let Some(e) = &error {
            ui.add_space(8.0);
            ui.colored_label(egui::Color32::RED, e);
        }

        if !busy && (clicked || submit_form) {
            match form {
                Ok(form) => {
                    login.password.clear();
                    let sessions = sessions.clone();
                    rt.spawn(async move { sessions.sign_in(form).await });
                }
                Err(e) => guard(state).login_error = Some(e),
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(url: &str, password: &str, register: bool) -> LoginView {
        LoginView {
            username: " ann ".into(),
            password: password.into(),
            invite_code: "code".into(),
            register,
            ..LoginView::new(Some(url.into()))
        }
    }

    #[test]
    fn only_registration_enforces_a_password_length() {
        let url = "https://chat.example.com/";
        assert!(form(url, "1234567", true).credentials().is_err());
        // Characters count, not bytes.
        assert!(form(url, "ééééééé", true).credentials().is_err());
        let ok = form(url, "12345678", true).credentials().unwrap();
        assert_eq!(ok.instance, "https://chat.example.com");
        assert_eq!(ok.username, "ann");
        assert_eq!(ok.invite_code.as_deref(), Some("code"));

        let login = form(url, "old", false).credentials().unwrap();
        assert_eq!(login.invite_code, None);
    }

    #[test]
    fn unencrypted_instances_need_a_confirmation_each() {
        let mut login = form("http://chat.example.com", "12345678", false);
        assert!(login.credentials().is_err());
        login.clear_accepted = login.clear_instance();
        assert!(login.credentials().is_ok());
        login.server_url = "http://other.example.com".into();
        assert!(login.credentials().is_err());
        login.server_url = "http://127.0.0.1:8080".into();
        assert!(login.credentials().is_ok());
    }
}
