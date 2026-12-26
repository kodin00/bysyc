//! eframe shell: owns the shared state, the store, the tokio handle, and
//! the view-lifetime widgets; delegates rendering to [`crate::views`] based
//! on the current phase.

use std::path::Path;
use std::sync::{Arc, Mutex};

use eframe::egui;

use crate::accounts::DataDir;
use crate::session::Sessions;
use crate::state::{self, ClientState};
use crate::store::Store;
use crate::views::login::LoginView;
use crate::views::main_view::MainView;

pub struct BysycApp {
    pub sessions: Sessions,
    pub state: Arc<Mutex<ClientState>>,
    /// Store of the Account on screen.
    pub store: Arc<Mutex<Store>>,
    pub rt: tokio::runtime::Handle,
    pub login: LoginView,
    pub main_view: MainView,
}

impl BysycApp {
    pub fn new(
        ctx: &egui::Context,
        state: Arc<Mutex<ClientState>>,
        data: DataDir,
        rt: tokio::runtime::Handle,
    ) -> Result<Self, String> {
        // Image loaders for the embedded SVG icons in the chat view (paper
        // plane / paper clip). Idempotent, so a re-created app is fine.
        egui_extras::install_image_loaders(ctx);

        // Current Noto Emoji as the emoji fallback font (the builtin copy
        // predates Unicode 11) — incoming messages and IME-typed emoji
        // render through it.
        install_fonts(ctx);

        let sessions = Sessions {
            data,
            state: Arc::clone(&state),
            rt: rt.clone(),
            ctx: ctx.clone(),
        };
        let app = BysycApp {
            login: LoginView::new(sessions.data.last_instance()),
            sessions: sessions.clone(),
            state,
            // Nothing is read or written before an Account's store
            // replaces this one (see `ui`).
            store: Arc::new(Mutex::new(Store::open(Path::new(":memory:"))?)),
            rt,
            main_view: MainView::new(),
        };
        app.rt.spawn(async move { sessions.restore().await });
        Ok(app)
    }

    fn render(&mut self, ui: &mut egui::Ui) {
        let (logged_in, opened) = {
            let mut st = state::guard(&self.state);
            (st.is_logged_in(), st.store.take())
        };
        if let Some(store) = opened {
            // The view caches plaintext and images by id, which only means
            // something within one Account.
            self.store = store;
            self.main_view = MainView::new();
        }
        if logged_in {
            crate::views::main_view::show(self, ui);
        } else {
            crate::views::login::show(self, ui);
        }
    }
}

impl eframe::App for BysycApp {
    /// Nothing to poll: background tasks call `ctx.request_repaint()` when
    /// state changes, and the UI recomputes transient displays (typing
    /// indicators, banners) while rendering.
    fn logic(&mut self, _ctx: &egui::Context, _frame: &mut eframe::Frame) {}

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.render(ui);
    }

    fn on_exit(&mut self) {
        crate::net::save_world(&self.state, &self.store, &mut None);
    }
}

/// Current Noto Emoji (monochrome outline), embedded at compile time.
/// Variable font; epaint renders the default (Regular) instance.
const NOTO_EMOJI: &[u8] = include_bytes!("../assets/fonts/NotoEmoji-Regular.ttf");

/// Replace epaint's bundled 2019 `NotoEmoji-Regular` (a fallback in both
/// default families via egui's `monochrome_emoji_fonts` feature) with the current one from [`NOTO_EMOJI`]. Called
/// once at app creation; `Context::set_fonts` rebuilds the font atlas, so
/// re-created apps are fine too.
///
/// egui/epaint rasterize fonts with skrifa and draw flat-color glyph
/// outlines only — bitmap color-emoji formats (Apple Color Emoji sbix, CBDT,
/// COLR) have no path, so anything outside the registered font set renders
/// as tofu. The bundled copy predates Unicode 11 (even 🙂 is missing);
/// replacing it lets incoming messages and IME-typed emoji render as
/// theme-tinted monochrome outlines. The font lives in `client/assets/fonts/`
/// under the SIL OFL 1.1 (`OFL.txt` beside it).
fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    // Same slot and scale tweak (emoji glyphs run tall) as the builtin, so
    // both the Proportional and Monospace fallback lists pick it up without
    // further edits.
    fonts.font_data.insert(
        "NotoEmoji-Regular".to_owned(),
        std::sync::Arc::new(
            egui::FontData::from_static(NOTO_EMOJI).tweak(egui::FontTweak {
                scale: 0.81, // Make smaller — matches the builtin entry
                ..Default::default()
            }),
        ),
    );
    ctx.set_fonts(fonts);
}

/// The embedded font must be a loadable sfnt (TrueType/OTF): a truncated or
/// HTML "download" would otherwise fail only at first emoji render.
#[test]
fn font_blob_is_sfnt() {
    assert!(!NOTO_EMOJI.is_empty());
    let magic: [u8; 4] = NOTO_EMOJI[..4].try_into().unwrap();
    assert!(
        magic == [0x00, 0x01, 0x00, 0x00] || magic == *b"OTTO" || magic == *b"true",
        "unexpected sfnt magic: {magic:?}"
    );
}

/// The replacement must register and parse through the real epaint font
/// pipeline (an unparsable font panics at first use). 🙂 is Unicode 9-era
/// and 🥲 is Unicode 13 — the builtin 2019 copy has neither, so this also
/// proves the upgrade actually took.
///
/// `Fonts::has_glyphs` cannot verify this: epaint's replacement sentinel
/// is '◻' (U+25FB), which NotoEmoji itself covers (the builtin copy too),
/// so every glyph the emoji font owns compares equal to the replacement
/// face and reports false — even on stock egui. Instead: shaping 🙂 and 🥲
/// must produce two glyphs with distinct atlas rectangles (tofu would
/// reuse the one replacement rectangle), and the live
/// "NotoEmoji-Regular" must be the shipped variable font (the 2019
/// builtin is static, so it reports no variation axes).
#[test]
fn installed_font_covers_modern_emoji() {
    let ctx = egui::Context::default();
    install_fonts(&ctx);
    // Fonts build lazily at the first pass begin (pixels_per_point is
    // unknown before then); building panics on any unparsable face, so
    // getting past this point proves our blob loaded.
    ctx.begin_pass(egui::RawInput::default());
    let galley = ctx.fonts_mut(|f| {
        f.layout(
            "🙂🥲".to_owned(),
            egui::FontId::proportional(14.0),
            egui::Color32::WHITE,
            100.0,
        )
    });
    // Rasterizing glyphs queues an atlas texture delta; drop it cleanly
    // (dropping it unapplied trips a debug assert in epaint).
    ctx.end_pass().textures_delta.clear();

    let uvs: Vec<_> = galley
        .rows
        .iter()
        .flat_map(|row| row.row.glyphs.iter().map(|g| g.uv_rect))
        .collect();
    assert_eq!(uvs.len(), 2, "expected one glyph per emoji");
    assert_ne!(
        uvs[0], uvs[1],
        "🙂 and 🥲 both resolved to the same (replacement) glyph"
    );

    let axes = ctx.fonts(|f| f.definitions().font_data["NotoEmoji-Regular"].variation_axes());
    assert!(
        !axes.is_empty(),
        "live NotoEmoji-Regular is static — the shipped variable font was not installed"
    );
}

/// Both screens render, and the view follows the Account that signed in.
#[tokio::test(flavor = "multi_thread")]
async fn the_app_switches_from_the_form_to_the_account() {
    use crate::testing::{DM, Stub, Tmp, eventually, message};

    let (stub, dir) = (Stub::start().await, Tmp::new("app"));
    stub.facts().messages.insert(1, message(1));
    let ctx = egui::Context::default();
    let state = Arc::new(Mutex::new(ClientState::new()));
    let data = DataDir::open(&dir.0).unwrap();
    let rt = tokio::runtime::Handle::current();
    let mut app = BysycApp::new(&ctx, state, data, rt).unwrap();
    let frame = |app: &mut BysycApp| {
        ctx.run_ui(egui::RawInput::default(), |ui| app.render(ui))
            .textures_delta
            .clear();
    };
    eventually("nothing to restore", || {
        matches!(state::guard(&app.state).phase, state::Phase::Disconnected)
    })
    .await;
    frame(&mut app);
    assert!(app.store.lock().unwrap().home().is_none());

    app.sessions.sign_in(stub.credentials("ann")).await;
    eventually("catch-up", || {
        state::guard(&app.state)
            .main()
            .is_some_and(|m| m.history.channels.contains(&DM))
    })
    .await;
    if let Some(m) = state::guard(&app.state).main_mut() {
        m.selected = state::Selection::Dm(DM);
    }
    frame(&mut app);
    let home = app.store.lock().unwrap().home().cloned();
    assert_eq!(home.unwrap().account.username, "ann");
    let st = state::guard(&app.state);
    assert_eq!(st.main().unwrap().messages[&DM].len(), 1);
}
