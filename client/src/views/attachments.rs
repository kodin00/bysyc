//! Attachments: two send flows, one render path (C4).
//!
//! **E2E-encrypted files** — arbitrary files keep the original C4 posture:
//! nothing but ciphertext ever leaves the client (ADR 0001). The raw bytes
//! are AES-GCM-encrypted locally by [`Engine::encrypt_file`], the key and
//! nonce ride the Megolm-encrypted [`Envelope::File`] alongside the message
//! row, and the server only ever brokers presigned PUT/GET URLs for the
//! encrypted blob.
//!
//! **Server-side images** — png/jpeg/webp/bmp and single-frame gif inputs
//! are downscaled to ≤ [`MAX_SEND_PX`] and re-encoded locally to lossy
//! WebP ([`WEBP_QUALITY`]; re-encoding
//! goes through raw pixels, so ALL EXIF/ICC/metadata is dropped — there is
//! no metadata path into the encoder), renamed to a random
//! `img_<hex>.webp` (the original filename never leaves the device), and
//! POSTed as plaintext bytes to `/attachments/image`, which validates the
//! WebP magic and stores them itself — no presigned PUT. Privacy tradeoff,
//! deliberate: these images are NOT end-to-end encrypted; the server (and
//! anyone who can read its object storage) sees them. What stays E2EE is
//! the message context around them (the [`Envelope::File`] still rides
//! Megolm — with empty key/nonce — so only channel members learn an image
//! was sent). Decoding and downscaling still happen here; there are no
//! server-side thumbnails. Animated GIFs cannot be re-encoded (no animated
//! WebP encoder), so they keep the encrypted file flow verbatim.
//!
//! Both flows persist the decrypted [`Envelope::File`] in the local store
//! at send/decrypt time, and [`MainState::backfill_plaintexts`] rebuilds
//! `file_meta` from it after a restart — without that, the chip and
//! preview would vanish (our own rows can never be re-decrypted: the
//! engine holds no Megolm self-import).
//!
//! Threading contract (the UI thread never blocks on files, dialogs,
//! crypto, or network):
//!
//! - `rfd` native dialogs run on their own `std::thread` (they block).
//! - `fs::read` + WebP re-encode / `encrypt_file` run on a dedicated
//!   `std::thread` kicked off by the composer's send flush (CPU-bound file
//!   work off the UI thread).
//! - Network + `spawn_blocking` decode/decrypt run on the tokio runtime;
//!   full-resolution decodes are gated by [`MAX_PARALLEL_DECODES`]
//!   permits (each holds a whole RGBA frame before the downscale).
//! - Decoded images cross back to the UI thread through an `mpsc` channel
//!   drained by [`drain_decoded`] — already converted to
//!   `egui::ColorImage` on the worker, so the UI thread only uploads;
//!   textures are created only on the UI thread (egui requirement).
//! - Save/Open exports ride the same rails (dialog `std::thread` → runtime
//!   → `spawn_blocking` write/opener) and report progress as strip rows in
//!   [`FILE_OPS`], which outlives a logout that wipes `MainState`
//!   mid-export so the row can still say how it ended.
//!
//! Memory and disk posture:
//!
//! - RAM keeps only the decoded-and-downscaled (≤ [`MAX_DECODE_PX`] px)
//!   RGBA thumbnails — never decrypted originals.
//! - The disk cache under the data dir (one file per attachment id) stores
//!   the bytes exactly as they sit in object storage: still-ENCRYPTED
//!   ciphertext for E2EE files, the already-server-visible WebP for
//!   server-side images. Each decoded image also persists a downscaled
//!   `<id>.thumb` PNG so the next load (and every load after a restart)
//!   skips the fetch/decrypt/full decode — only ever the thumbnail,
//!   never the plaintext original. Plaintext originals are only ever
//!   written when the user explicitly Saves or Opens.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use eframe::egui;

use bysyc_common::protocol::{
    AttachmentMeta, CreateAttachmentRequest, MessageDto, MessageKind, SendMessageRequest,
};

use crate::accounts::{create_private_dir, create_private_file, random_hex32};
use crate::crypto::{Engine, Envelope};
use crate::net::{self, Net, NetHandle, read_capped};
use crate::state::{
    ClientState, MainState, Phase, UploadPhase, UploadStatus, file_row_text, guard, human_size,
    is_image_name, now_ms,
};
use crate::store::Store;

use super::main_view::{MainView, net_handle};

/// Hard cap on the raw file we will read (the server caps ciphertext at
/// 50 MiB; AES-GCM adds 28 bytes and the envelope a little more).
pub const MAX_RAW_FILE_BYTES: usize = 48 * 1024 * 1024;
/// Largest stored attachment we download: the Instance's own upload cap.
const MAX_STORED_BYTES: usize = 50 * 1024 * 1024;
/// Largest image side and decoded size accepted. A small file can claim
/// dimensions that would take gigabytes to decode.
const MAX_IMAGE_SIDE: u32 = 16_384;
const MAX_IMAGE_BYTES: u64 = 256 * 1024 * 1024;
/// Lossy WebP quality for the server-side image flow (libwebp's 0–100
/// scale; 78 sits just under libwebp's default of 75–80 territory).
pub const WEBP_QUALITY: f32 = 78.0;
/// Longest side an uploaded image keeps: inputs are downscaled to ≤ this
/// before the WebP re-encode, so a 12 MP phone photo ships as a bounded
/// ~2048px WebP instead of a multi-megabyte original-resolution one
/// (smaller inputs pass through untouched).
pub const MAX_SEND_PX: u32 = 2048;
/// Images at or below this decrypted size fetch + decode automatically;
/// bigger ones wait for an explicit "load image" click.
pub const AUTO_IMAGE_BYTES: i64 = 2 * 1024 * 1024;
/// Longest side of a decoded image kept in RAM (display scales it down
/// further); the original stays on disk (encrypted) for Save/Open.
pub const MAX_DECODE_PX: u32 = 1024;
/// Inline thumbnail cap in the chat row (popup gets more).
pub const INLINE_IMAGE_PX: f32 = 256.0;
/// Popup cap — roughly a laptop half-screen.
pub const POPUP_IMAGE_PX: egui::Vec2 = egui::Vec2::new(900.0, 700.0);
/// Concurrent full-resolution decodes allowed at once. Each one holds a
/// whole RGBA frame in memory before the downscale (4K ≈ 50 MB), so an
/// unbounded fan-out of auto-fetched images is a memory spike, not a
/// throughput win.
pub const MAX_PARALLEL_DECODES: usize = 2;

/// Fresh upload ids for the progress strip (UI-thread allocated).
static UPLOAD_SEQ: AtomicU64 = AtomicU64::new(1);
/// Fresh Save/Open ids for the export rows of the same strip.
static FILE_OP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Upload ids the user cancelled from the strip ("x" on an active row). The
/// pipeline consumes the flag at its phase boundaries; a presigned PUT
/// already on the wire is best-effort — it finishes, we just stop tracking.
static CANCELLED_UPLOADS: LazyLock<Mutex<HashSet<u64>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

/// A client WITHOUT our bearer token, shared by every presigned PUT/GET:
/// presigned endpoints reject (or mis-auth) Authorization headers, so these
/// transfers must not use [`Net`]'s authed plumbing — and one client means
/// one TLS connection pool instead of a fresh handshake per transfer.
static PRESIGNED: LazyLock<reqwest::Client> = LazyLock::new(|| {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .build()
        .unwrap_or_default()
});

/// The receive-path decode gate ([`MAX_PARALLEL_DECODES`] permits): each
/// gated decode allocates a full-resolution RGBA frame before the
/// thumbnail step, so auto-fetched images must not all decode at once.
static DECODE_PERMITS: LazyLock<tokio::sync::Semaphore> =
    LazyLock::new(|| tokio::sync::Semaphore::new(MAX_PARALLEL_DECODES));

// ---------------------------------------------------------------------------
// Send path
// ---------------------------------------------------------------------------

/// One file queued in the composer, waiting to ride the channel's next
/// send (attach pick or OS drop). Nothing is read or sent until then.
pub struct PendingFile {
    pub path: PathBuf,
    /// Display name, sanitized exactly as the send pipeline will send it.
    pub name: String,
}

/// "+ attach": open a native file picker and queue the chosen file with
/// this channel's composer — nothing sends until Enter / the send button
/// flushes the pending strip (see the chat view's send path).
///
/// rfd's sync dialog parks its thread, so it is never the UI thread (it is
/// a windowed app, which is the one context rfd allows dialogs from any
/// thread). The channel is captured at click time: the dialog may outlive
/// a channel switch.
pub fn begin_attach(ctx: &egui::Context, mv: &MainView, ch: i64) {
    let tx = mv.attach_tx.clone();
    let ctx = ctx.clone();
    std::thread::spawn(move || {
        if let Some(path) = rfd::FileDialog::new().pick_file() {
            let _ = tx.send((ch, path));
        }
        ctx.request_repaint();
    });
}

/// Queue one file with a channel's composer (attach pick or OS drop).
pub fn add_pending(mv: &mut MainView, ch: i64, path: PathBuf) {
    let name = sanitize_filename(
        &path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "file".into()),
    );
    mv.pending
        .entry(ch)
        .or_default()
        .push(PendingFile { path, name });
}

/// Files dropped onto the window this frame queue with the viewed
/// channel's composer — the same pending state the attach button feeds.
/// egui hands dropped files over for a single frame only, so this runs
/// every frame; entries without a usable plain-file path (directories) are
/// skipped. Nothing here sends.
pub fn add_dropped(ui: &egui::Ui, mv: &mut MainView, ch: i64) {
    for file in ui.input(|i| i.raw.dropped_files.clone()) {
        let path = file.path().to_path_buf();
        if path.is_file() {
            add_pending(mv, ch, path);
        }
    }
}

/// The pending-attachment strip above the composer: one row per queued
/// file, removable with "x", sent with the channel's next send.
pub fn pending_ui(ui: &mut egui::Ui, mv: &mut MainView, ch: i64) {
    let mut remove: Option<usize> = None;
    let Some(files) = mv.pending.get(&ch) else {
        return;
    };
    for (idx, f) in files.iter().enumerate() {
        ui.horizontal(|ui| {
            ui.weak(format!("📎 {}", f.name));
            if ui.small_button("x").clicked() {
                remove = Some(idx);
            }
        });
    }
    if let Some(idx) = remove
        && let Some(files) = mv.pending.get_mut(&ch)
    {
        files.remove(idx);
    }
}

/// Send one queued composer attachment: read, then either re-encode to
/// lossy WebP or AES-GCM encrypt on a dedicated `std::thread` (all slow
/// enough to matter for 48 MiB), then the network half continues on the
/// runtime via [`upload_image_and_send`] or [`upload_and_send`].
/// Progress is tracked in [`MainState::uploads`] keyed by a fresh
/// [`UPLOAD_SEQ`] id.
#[allow(clippy::too_many_arguments)]
pub fn queue_upload(
    state: &Arc<Mutex<ClientState>>,
    store: &Arc<Mutex<Store>>,
    rt: &tokio::runtime::Handle,
    ctx: &egui::Context,
    mv: &mut MainView,
    ch: i64,
    file: PendingFile,
) {
    // Gather everything the background threads need while still on the UI
    // thread: account id, engine, session generation, temp row id.
    let gather = {
        let st = guard(state);
        st.main()
            .map(|m| (m.account.id, m.engine.clone(), st.ws_generation))
    };
    let Some((me, engine, generation)) = gather else {
        return;
    };
    let Some(engine) = engine else {
        if let Some(m) = guard(state).main_mut() {
            m.notice = Some("crypto engine unavailable — attachments are disabled".into());
        }
        return;
    };

    let temp = mv.temp_id;
    mv.temp_id -= 1;
    let upload_id = UPLOAD_SEQ.fetch_add(1, Ordering::Relaxed);
    if let Some(m) = guard(state).main_mut() {
        m.uploads.push(UploadStatus {
            id: upload_id,
            name: file.name.clone(),
            phase: UploadPhase::Encrypting,
        });
    }

    let state = Arc::clone(state);
    let store = Arc::clone(store);
    let rt = rt.clone();
    let ctx = ctx.clone();

    std::thread::spawn(move || {
        if !session_alive(&state, generation) {
            drop_upload(&state, upload_id);
            return;
        }

        let bytes = match std::fs::read(&file.path) {
            Ok(b) => b,
            Err(e) => {
                fail_upload(&state, upload_id, format!("read: {e}"));
                ctx.request_repaint();
                return;
            }
        };
        if bytes.len() > MAX_RAW_FILE_BYTES {
            fail_upload(
                &state,
                upload_id,
                format!(
                    "file is {} — the limit is {}",
                    human_size(bytes.len() as i64),
                    human_size(MAX_RAW_FILE_BYTES as i64)
                ),
            );
            ctx.request_repaint();
            return;
        }
        if upload_stopped(&state, upload_id, ch, temp) {
            ctx.request_repaint();
            return;
        }
        // Image inputs take the server-side WebP flow: re-encode right here
        // (CPU-bound, same thread) and hand off to the image upload task.
        // Non-images and animated GIFs fall through to the encrypted flow.
        // The re-encode never compares sizes — the WebP is sent even when
        // it is the larger of the two.
        if let Some(webp) = maybe_webp(&bytes) {
            ctx.request_repaint();
            if upload_stopped(&state, upload_id, ch, temp) {
                ctx.request_repaint();
                return;
            }
            let job = ImageUploadJob {
                me,
                ch,
                generation,
                upload_id,
                temp,
                name: random_image_name(),
                webp,
            };
            rt.spawn(upload_image_and_send(state, store, ctx, engine, job));
            return;
        }
        let (ciphertext, key_b64, nonce_b64) = match engine.encrypt_file(&bytes) {
            Ok(x) => x,
            Err(e) => {
                fail_upload(&state, upload_id, format!("encrypt: {e}"));
                ctx.request_repaint();
                return;
            }
        };
        ctx.request_repaint();
        if upload_stopped(&state, upload_id, ch, temp) {
            ctx.request_repaint();
            return;
        }

        // Network half on the runtime.
        let upload = UploadJob {
            me,
            ch,
            generation,
            upload_id,
            temp,
            name: file.name,
            size: bytes.len(),
            ciphertext,
            key_b64,
            nonce_b64,
        };
        rt.spawn(upload_and_send(state, store, ctx, engine, upload));
    });
}

/// Everything `upload_and_send` needs, bundled so the async fn's future is
/// plain data + shared state.
struct UploadJob {
    me: i64,
    ch: i64,
    generation: u64,
    upload_id: u64,
    temp: i64,
    name: String,
    /// Decrypted size (envelope `size`); the server sees only ciphertext len.
    size: usize,
    ciphertext: Vec<u8>,
    key_b64: String,
    nonce_b64: String,
}

/// Reserve → presigned PUT → Megolm-encrypted File envelope → message POST.
async fn upload_and_send(
    state: Arc<Mutex<ClientState>>,
    store: Arc<Mutex<Store>>,
    ctx: egui::Context,
    engine: Arc<Engine>,
    job: UploadJob,
) {
    let UploadJob {
        me,
        ch,
        generation,
        upload_id,
        temp,
        name,
        size,
        ciphertext,
        key_b64,
        nonce_b64,
    } = job;

    set_upload(&state, upload_id, |u| u.phase = UploadPhase::Uploading);
    ctx.request_repaint();

    let Some(h) = net_handle(&state) else {
        fail_upload(&state, upload_id, "not connected".into());
        ctx.request_repaint();
        return;
    };
    if upload_stopped(&state, upload_id, ch, temp) {
        ctx.request_repaint();
        return;
    }

    // 1. Reserve the attachment: the server records id/name/ciphertext-size/
    //    nonce (all non-secret) and hands back a presigned PUT URL.
    let created = match h
        .net
        .create_attachment(&CreateAttachmentRequest {
            name: name.clone(),
            size: ciphertext.len() as i64,
            nonce: nonce_b64.clone(),
        })
        .await
    {
        Ok(c) => c,
        Err(e) => {
            fail_upload(&state, upload_id, format!("reserve: {e}"));
            ctx.request_repaint();
            return;
        }
    };
    let att = created.attachment;

    if upload_stopped(&state, upload_id, ch, temp) {
        // Cancelled after presign: the reserved id simply never receives
        // its ciphertext (an orphan the server never exposes).
        ctx.request_repaint();
        return;
    }

    // The File envelope the receivers will decrypt. `size` is the ORIGINAL
    // size — the receiver's "[file: name (size)]" row and auto-image
    // decision use it.
    let envelope = Envelope::File {
        name: name.clone(),
        size: size as i64,
        nonce: nonce_b64.clone(),
        key: key_b64.clone(),
        attachment_id: att.id,
    };

    // Optimistic row, do_send-style: negative temp id, replaced when the
    // POST lands.
    {
        let optimistic = MessageDto {
            id: temp,
            channel_id: ch,
            sender_id: me,
            kind: MessageKind::Chat,
            content: file_row_text(&envelope),
            reply_to: None,
            attachment: Some(att.clone()),
            created_at_ms: now_ms(),
        };
        let mut st = guard(&state);
        if let Some(m) = st.main_mut() {
            m.messages.entry(ch).or_default().push(optimistic);
        }
    }

    // 2. PUT the ciphertext to the presigned URL — no Authorization header,
    //    the URL signature IS the authorization; no Content-Type either
    //    (plain byte PUT).
    if let Err(e) = put_presigned(&created.upload_url, &ciphertext).await {
        remove_temp(&state, ch, temp);
        fail_upload(&state, upload_id, format!("upload: {e}"));
        ctx.request_repaint();
        return;
    }
    if upload_stopped(&state, upload_id, ch, temp) {
        // The PUT already went out — best-effort: pull the optimistic row
        // and stop tracking instead of posting the message that would
        // reveal the file.
        ctx.request_repaint();
        return;
    }
    if !session_alive(&state, generation) {
        // Logged out mid-upload; the whole MainState (temp row included) is
        // already gone or about to be.
        drop_upload(&state, upload_id);
        return;
    }

    // 3. Wrap the key material in the channel's Megolm session (share-first
    //    rule applies exactly as for chat) and POST the message row.
    set_upload(&state, upload_id, |u| u.phase = UploadPhase::Sending);
    ctx.request_repaint();
    match encrypt_share_and_send(
        &state,
        &store,
        &h.net,
        &engine,
        ch,
        &envelope,
        temp,
        Some(att.id),
    )
    .await
    {
        Ok(dto) => {
            let mut st = guard(&state);
            if let Some(m) = st.main_mut() {
                // Our own engine holds no self-import, so act as if we had
                // just decrypted our own File envelope — that is exactly
                // what receivers do.
                m.file_meta.insert(dto.id, envelope);
                set_upload_on(m, upload_id, |u| u.phase = UploadPhase::Done);
            }
            clear_upload_cancel(upload_id);
        }
        Err(e) => {
            remove_temp(&state, ch, temp);
            fail_upload(&state, upload_id, e);
        }
    }
    ctx.request_repaint();
}

/// The encrypted send path shared by the chat composer and attachments:
/// Megolm-encrypt `envelope`, honor the share-first rule (bootstrap or
/// rotation share goes out strictly BEFORE the message POST), then POST and
/// reconcile the optimistic temp row.
///
/// On `Err` nothing is cleaned up — the caller owns the temp row and
/// decides what the user sees.
#[allow(clippy::too_many_arguments)]
pub async fn encrypt_share_and_send(
    state: &Arc<Mutex<ClientState>>,
    store: &Arc<Mutex<Store>>,
    net: &Net,
    engine: &Arc<Engine>,
    channel_id: i64,
    envelope: &Envelope,
    temp: i64,
    attachment_id: Option<i64>,
) -> Result<MessageDto, String> {
    // Everything crypto needs, gathered under one state lock up front
    // (do_send's pattern; never the reverse order).
    let gather = {
        let st = guard(state);
        st.main().map(|m| {
            (
                m.channel_peer_ids(channel_id),
                !m.outbound.contains(&channel_id),
                m.outbound_sid.get(&channel_id).cloned(),
            )
        })
    };
    let Some((peers, need_share, known_sid)) = gather else {
        return Err("signed out".into());
    };

    let plaintext = serde_json::to_string(envelope).map_err(|e| format!("serialize: {e}"))?;
    let (sid, ciphertext) = engine
        .megolm_encrypt(channel_id, &plaintext)
        .map_err(|e| format!("encrypt: {e}"))?;

    let rotated = known_sid.as_deref() != Some(sid.as_str());
    if need_share || rotated {
        net::share_session_with_peers(state, engine, net, channel_id, peers).await;
        {
            let mut st = guard(state);
            if let Some(m) = st.main_mut() {
                m.outbound.insert(channel_id);
                m.outbound_sid.insert(channel_id, sid.clone());
            }
        }
        net::persist_outbound(state, store);
    }

    let reply_to = match envelope {
        Envelope::Chat { reply_to, .. } => *reply_to,
        _ => None,
    };
    let req = SendMessageRequest {
        kind: MessageKind::Chat,
        content: ciphertext,
        reply_to,
        attachment_id,
    };
    let dto = net::send_message(net, channel_id, &req).await?;

    {
        // Our own row: the engine deliberately holds no self-import, so
        // store the outgoing plaintext directly (File rows get the
        // "[file: …]" placeholder, same as receivers).
        let s = guard(store);
        let _ = s.append_message(&dto);
        // File envelopes outlive the process: persist the decrypted JSON so
        // backfill can rebuild file_meta after a restart (our own rows can
        // never be re-decrypted — the engine holds no Megolm self-import).
        if matches!(envelope, Envelope::File { .. })
            && let Ok(json) = envelope.to_json()
        {
            let _ = s.set_file_envelope(dto.id, &json);
        }
        let own_plaintext = match envelope {
            Envelope::Chat { text, .. } => text.clone(),
            Envelope::File { .. } => file_row_text(envelope),
            _ => String::new(),
        };
        if !own_plaintext.is_empty() {
            let _ = s.set_plaintext(dto.id, &own_plaintext);
        }
    }
    let mut st = guard(state);
    if let Some(m) = st.main_mut() {
        m.replace_temp(temp, dto.clone());
    }
    Ok(dto)
}

// ---------------------------------------------------------------------------
// Server-side image flow: re-encode → plaintext WebP → POST /attachments/image
// ---------------------------------------------------------------------------

/// Re-encode an image input as lossy WebP, if it qualifies for the
/// server-side image flow: png / jpeg / webp / bmp and single-frame gif.
/// Animated GIFs (more than one frame) return `None` — there is no animated
/// WebP encoder here, so they keep the encrypted file flow. A decode or
/// re-encode failure also returns `None`, falling back rather than failing
/// the send.
fn maybe_webp(bytes: &[u8]) -> Option<Vec<u8>> {
    use image::ImageFormat::{Bmp, Gif, Jpeg, Png, WebP};
    match image::guess_format(bytes).ok()? {
        Png | Jpeg | WebP | Bmp => reencode_webp(bytes),
        Gif if !is_animated_gif(bytes) => reencode_webp(bytes),
        _ => None,
    }
}

/// GIFs with more than one frame. Conservative on errors: a GIF we cannot
/// decode is treated as animated (the encrypted flow can always carry it).
fn is_animated_gif(bytes: &[u8]) -> bool {
    use image::AnimationDecoder;
    image::codecs::gif::GifDecoder::new(std::io::Cursor::new(bytes))
        .map(|dec| dec.into_frames().count() > 1)
        .unwrap_or(true)
}

/// Decode an image, refusing oversized ones before their pixels are
/// allocated.
fn decode_image(bytes: &[u8]) -> Result<image::DynamicImage, String> {
    use image::ImageDecoder as _;
    let mut reader = image::ImageReader::new(std::io::Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|e| format!("decode: {e}"))?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_IMAGE_SIDE);
    limits.max_image_height = Some(MAX_IMAGE_SIDE);
    limits.max_alloc = Some(MAX_IMAGE_BYTES);
    reader.limits(limits);
    let decoder = reader.into_decoder().map_err(|e| format!("decode: {e}"))?;
    if decoder.total_bytes() > MAX_IMAGE_BYTES {
        return Err("decode: image too large".into());
    }
    image::DynamicImage::from_decoder(decoder).map_err(|e| format!("decode: {e}"))
}

/// Decode to raw pixels, downscale to ≤ [`MAX_SEND_PX`], and re-encode as
/// lossy WebP at [`WEBP_QUALITY`] — the upload is bounded no matter what
/// the phone camera produced. Going through pixels is also the metadata
/// story: EXIF/ICC/text chunks have no path into this encoder, so none can
/// survive. Alpha is preserved when present.
fn reencode_webp(bytes: &[u8]) -> Option<Vec<u8>> {
    let img = match decode_image(bytes) {
        Ok(img) => img,
        Err(e) => {
            eprintln!("bysyc: image decode for WebP re-encode failed: {e}");
            return None;
        }
    };
    // `thumbnail` alone would also UPSCALE small inputs (image's
    // resize_dimensions has no "never grow" clamp), so only shrink what
    // actually exceeds the cap.
    let img = if img.width() > MAX_SEND_PX || img.height() > MAX_SEND_PX {
        img.thumbnail(MAX_SEND_PX, MAX_SEND_PX)
    } else {
        img
    };
    let (width, height) = (img.width(), img.height());
    let encoded = if img.color().has_alpha() {
        let rgba = img.to_rgba8();
        webp::Encoder::from_rgba(rgba.as_raw(), width, height).encode(WEBP_QUALITY)
    } else {
        let rgb = img.to_rgb8();
        webp::Encoder::from_rgb(rgb.as_raw(), width, height).encode(WEBP_QUALITY)
    };
    Some(encoded.to_vec())
}

/// Random server-side image name, `img_<16 hex chars>.webp` from 8 random
/// bytes. The original filename never leaves the device on this flow.
fn random_image_name() -> String {
    use rand::Rng;
    let mut b = [0u8; 8];
    rand::rng().fill_bytes(&mut b);
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("img_{hex}.webp")
}

/// Everything `upload_image_and_send` needs: the re-encoded WebP plus its
/// send context — [`UploadJob`]'s shape minus the crypto fields (there is
/// nothing to encrypt client-side on this flow).
struct ImageUploadJob {
    me: i64,
    ch: i64,
    generation: u64,
    upload_id: u64,
    temp: i64,
    /// Random `img_<hex>.webp`, generated at queue time.
    name: String,
    webp: Vec<u8>,
}

/// POST the raw WebP body to `/attachments/image` — the server validates
/// the WebP magic, assigns its own name, and stores the bytes; no presigned
/// PUT. Then wrap an empty-key File envelope in Megolm and POST the message
/// row exactly like the encrypted flow. The envelope still rides Megolm so
/// only channel members learn an image was sent; the image BYTES are
/// server-visible by design (see the module doc's privacy tradeoff).
async fn upload_image_and_send(
    state: Arc<Mutex<ClientState>>,
    store: Arc<Mutex<Store>>,
    ctx: egui::Context,
    engine: Arc<Engine>,
    job: ImageUploadJob,
) {
    let ImageUploadJob {
        me,
        ch,
        generation,
        upload_id,
        temp,
        name,
        webp,
    } = job;

    set_upload(&state, upload_id, |u| u.phase = UploadPhase::Uploading);
    ctx.request_repaint();

    let Some(h) = net_handle(&state) else {
        fail_upload(&state, upload_id, "not connected".into());
        ctx.request_repaint();
        return;
    };
    if upload_stopped(&state, upload_id, ch, temp) {
        ctx.request_repaint();
        return;
    }

    let att = match h.net.upload_image(&webp).await {
        Ok(r) => r.attachment,
        Err(e) => {
            fail_upload(&state, upload_id, format!("image upload: {e}"));
            ctx.request_repaint();
            return;
        }
    };
    if upload_stopped(&state, upload_id, ch, temp) {
        // Cancelled after the store landed: no message ever references the
        // object, so it is just an orphan the server never exposes.
        ctx.request_repaint();
        return;
    }
    if !session_alive(&state, generation) {
        // Logged out mid-send; the whole MainState (temp row included) is
        // already gone or about to be.
        drop_upload(&state, upload_id);
        return;
    }

    // Empty key/nonce marks "not client-encrypted" — receivers (and we,
    // after a restart) skip the decrypt step and decode the stored bytes
    // directly. `size` is what receivers will actually download: the WebP.
    let envelope = Envelope::File {
        name: name.clone(),
        size: webp.len() as i64,
        nonce: String::new(),
        key: String::new(),
        attachment_id: att.id,
    };

    // Optimistic row, do_send-style: negative temp id, replaced when the
    // POST lands.
    {
        let optimistic = MessageDto {
            id: temp,
            channel_id: ch,
            sender_id: me,
            kind: MessageKind::Chat,
            content: file_row_text(&envelope),
            reply_to: None,
            attachment: Some(att.clone()),
            created_at_ms: now_ms(),
        };
        let mut st = guard(&state);
        if let Some(m) = st.main_mut() {
            m.messages.entry(ch).or_default().push(optimistic);
        }
    }

    set_upload(&state, upload_id, |u| u.phase = UploadPhase::Sending);
    ctx.request_repaint();
    match encrypt_share_and_send(
        &state,
        &store,
        &h.net,
        &engine,
        ch,
        &envelope,
        temp,
        Some(att.id),
    )
    .await
    {
        Ok(dto) => {
            let mut st = guard(&state);
            if let Some(m) = st.main_mut() {
                // Same self-decrypt fiction as the encrypted flow: receivers
                // would have this envelope in file_meta, so we do too.
                m.file_meta.insert(dto.id, envelope);
                set_upload_on(m, upload_id, |u| u.phase = UploadPhase::Done);
            }
            clear_upload_cancel(upload_id);
        }
        Err(e) => {
            remove_temp(&state, ch, temp);
            fail_upload(&state, upload_id, e);
        }
    }
    ctx.request_repaint();
}

// ---------------------------------------------------------------------------
// Presigned URL plumbing (no Authorization header — the signature is in it)
// ---------------------------------------------------------------------------

/// Tolerate relative presigned URLs by prefixing the REST base.
fn absolute(base: &str, url: &str) -> String {
    if url.starts_with("http://") || url.starts_with("https://") {
        url.to_string()
    } else if url.starts_with('/') {
        format!("{}{url}", base.trim_end_matches('/'))
    } else {
        format!("{}/{url}", base.trim_end_matches('/'))
    }
}

/// Presigned PUT/GET ride [`PRESIGNED`] — see its doc for why that client
/// carries no Authorization header.
async fn put_presigned(url: &str, body: &[u8]) -> Result<(), String> {
    let rsp = PRESIGNED
        .put(url)
        .body(body.to_vec())
        .send()
        .await
        // The URL is the credential; keep it out of the message.
        .map_err(|e| e.without_url().to_string())?;
    if rsp.status().is_success() {
        Ok(())
    } else {
        Err(format!("HTTP {}", rsp.status()))
    }
}

async fn get_presigned(url: &str) -> Result<Vec<u8>, String> {
    let rsp = PRESIGNED
        .get(url)
        .send()
        .await
        .map_err(|e| e.without_url().to_string())?;
    if !rsp.status().is_success() {
        return Err(format!("HTTP {}", rsp.status()));
    }
    read_capped(rsp, MAX_STORED_BYTES)
        .await
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Attachment-bytes disk cache (filename = attachment id; bytes as stored)
// ---------------------------------------------------------------------------

/// Attachment ids are only unique within an Instance, so each Account has
/// its own `cache` dir ([`Store::attachment_cache`]).
fn cache_path(cache: &Path, attachment_id: i64) -> PathBuf {
    cache.join(attachment_id.to_string())
}

/// Best effort: a failed write costs the next load a download.
fn write_cache(path: &Path, bytes: &[u8]) {
    if let Some(dir) = path.parent()
        && create_private_dir(dir).is_ok()
    {
        let _ = std::fs::write(path, bytes);
    }
}

/// The bytes of an attachment exactly as they sit in object storage —
/// still-encrypted ciphertext for E2EE files, the server-visible WebP for
/// server-side images: disk cache first, else a fresh presigned GET (URLs
/// expire, so never cache the URL) which then populates the cache. The
/// cache read/write ride a blocking thread — up to 48 MiB of sync fs has
/// no business parking an async worker.
async fn ensure_bytes(h: &NetHandle, attachment_id: i64) -> Result<Vec<u8>, String> {
    let cached = h.cache.as_deref().map(|c| cache_path(c, attachment_id));
    if let Some(p) = cached.clone()
        && let Ok(Ok(bytes)) = tokio::task::spawn_blocking(move || std::fs::read(p)).await
    {
        return Ok(bytes);
    }
    let dl = h.net.attachment_download_url(attachment_id).await?;
    let url = absolute(h.net.base(), &dl.url);
    let mut bytes = get_presigned(&url).await?;
    if let Some(p) = cached {
        // The closure hands the bytes back so there is no 48 MiB clone
        // just to persist them.
        bytes = tokio::task::spawn_blocking(move || {
            write_cache(&p, &bytes);
            bytes
        })
        .await
        .map_err(|e| format!("worker: {e}"))?;
    }
    Ok(bytes)
}

/// Produce the exportable bytes for an export row: cache/download → (E2EE
/// attachments only) AES-GCM decrypt on a blocking thread, moving the row
/// through its Downloading/Decrypting phases as it goes. Server-side images
/// (`encrypted == false`) return the stored WebP as-is — nothing to
/// decrypt. Returns the ORIGINAL plaintext bytes (kept only in this task's
/// scope — never in long-lived state).
async fn materialize(
    ctx: &egui::Context,
    op_id: u64,
    state: &Arc<Mutex<ClientState>>,
    attachment_id: i64,
    encrypted: bool,
    key_b64: &str,
    nonce_b64: &str,
) -> Result<Vec<u8>, String> {
    let h = net_handle(state).ok_or("not connected")?;
    set_file_op_phase(op_id, FileOpPhase::Downloading);
    ctx.request_repaint();
    let stored = ensure_bytes(&h, attachment_id).await?;
    if !encrypted {
        return Ok(stored);
    }
    let Some(engine) = guard(state).main().and_then(|m| m.engine.clone()) else {
        return Err("crypto engine unavailable".into());
    };
    let (key, nonce) = (key_b64.to_string(), nonce_b64.to_string());
    set_file_op_phase(op_id, FileOpPhase::Decrypting);
    ctx.request_repaint();
    tokio::task::spawn_blocking(move || {
        engine
            .decrypt_file(&stored, &key, &nonce)
            .map_err(|e| format!("decrypt: {e}"))
    })
    .await
    .map_err(|e| format!("worker: {e}"))?
}

// ---------------------------------------------------------------------------
// Image decode (worker) → texture (UI thread)
// ---------------------------------------------------------------------------

/// A decoded, downscaled image crossing from a worker to the UI thread —
/// already an egui [`egui::ColorImage`] (plain data, `Send`), so the RGBA
/// copy + premultiply happens on the worker and the UI thread only
/// uploads the texture.
pub struct DecodedImage {
    pub attachment_id: i64,
    pub color: egui::ColorImage,
}

/// Where the persisted `<id>.thumb` of an attachment lives (alongside the
/// stored bytes, same dir, so the cache stays one file per attachment plus
/// its thumb).
fn thumb_path(cache: &Path, attachment_id: i64) -> PathBuf {
    cache.join(format!("{attachment_id}.thumb"))
}

/// The persisted `<id>.thumb` bytes, if the file exists AND its magic
/// bytes name a decodable image — a write torn by a crash or quit fails
/// the sniff, and the load falls back to the full pipeline instead of
/// dying on a decode error.
fn read_cached_thumb(cache: &Path, attachment_id: i64) -> Option<Vec<u8>> {
    let bytes = std::fs::read(thumb_path(cache, attachment_id)).ok()?;
    image::guess_format(&bytes).ok()?;
    Some(bytes)
}

/// Persist a decoded thumbnail as a lossless PNG (≤ [`MAX_DECODE_PX`] a
/// side) so the next load — including after a restart — skips the fetch,
/// the decrypt, and the full-resolution decode. `ColorImage` pixels are
/// already premultiplied for the texture; they are stored as-is and
/// reloaded premultiplied ([`decode_cached_thumb`]), so the round trip
/// never double-premultiplies translucent edges. Best-effort: a failed
/// write only costs the next load the full pipeline.
fn write_cached_thumb(cache: &Path, attachment_id: i64, img: &DecodedImage) {
    use image::ImageEncoder as _;
    let (width, height) = (img.color.size[0] as u32, img.color.size[1] as u32);
    let mut raw = Vec::with_capacity(img.color.pixels.len() * 4);
    for c in &img.color.pixels {
        raw.extend_from_slice(&c.to_array());
    }
    let Some(frame) = image::RgbaImage::from_raw(width, height, raw) else {
        return;
    };
    let mut png = Vec::new();
    if image::codecs::png::PngEncoder::new(&mut png)
        .write_image(
            frame.as_raw(),
            width,
            height,
            image::ExtendedColorType::Rgba8,
        )
        .is_ok()
    {
        write_cache(&thumb_path(cache, attachment_id), &png);
    }
}

/// Decrypt + decode + downscale on a blocking thread. Only the ≤
/// [`MAX_DECODE_PX`] thumbnail survives; the original plaintext is dropped.
fn decode_thumbnail(
    engine: &Engine,
    encrypted: &[u8],
    key_b64: &str,
    nonce_b64: &str,
    attachment_id: i64,
) -> Result<DecodedImage, String> {
    let plain = engine
        .decrypt_file(encrypted, key_b64, nonce_b64)
        .map_err(|e| format!("decrypt: {e}"))?;
    decode_thumbnail_bytes(&plain, attachment_id)
}

/// Decode + downscale already-plaintext image bytes (the server-side WebP
/// flow skips the decrypt step entirely), converting to [`egui::ColorImage`]
/// here on the worker instead of on the UI thread.
fn decode_thumbnail_bytes(plain: &[u8], attachment_id: i64) -> Result<DecodedImage, String> {
    let img = decode_image(plain)?;
    let thumb = img.thumbnail(MAX_DECODE_PX, MAX_DECODE_PX);
    let rgba = thumb.to_rgba8();
    let (width, height) = rgba.dimensions();
    Ok(DecodedImage {
        attachment_id,
        color: egui::ColorImage::from_rgba_unmultiplied(
            [width as usize, height as usize],
            rgba.as_raw(),
        ),
    })
}

/// The persisted `<id>.thumb` decoded, or `None` when there is no usable
/// one (absent, torn, or undecodable) — the caller then runs the full
/// fetch+decrypt+decode pipeline, which rewrites it. Cheap by design (a
/// ≤ [`MAX_DECODE_PX`] PNG), so it needs no [`DECODE_PERMITS`] gate.
async fn decode_cached_thumb(cache: Option<PathBuf>, attachment_id: i64) -> Option<DecodedImage> {
    let cache = cache?;
    tokio::task::spawn_blocking(move || {
        let plain = read_cached_thumb(&cache, attachment_id)?;
        let img = image::load_from_memory(&plain).ok()?;
        let rgba = img.to_rgba8();
        let (width, height) = rgba.dimensions();
        Some(DecodedImage {
            attachment_id,
            // Stored premultiplied (see write_cached_thumb), reloaded as
            // such — no second premultiply pass.
            color: egui::ColorImage::from_rgba_premultiplied(
                [width as usize, height as usize],
                rgba.as_raw(),
            ),
        })
    })
    .await
    .ok()
    .flatten()
}

/// Kick off (or join) the fetch-decode pipeline for one image attachment.
/// The result lands in `mv.image_cache` via [`drain_decoded`].
pub fn fetch_image(
    state: &Arc<Mutex<ClientState>>,
    rt: &tokio::runtime::Handle,
    mv: &MainView,
    ctx: &egui::Context,
    att: &AttachmentMeta,
    key_b64: &str,
    nonce_b64: &str,
) {
    // Gather handle + engine BEFORE the inflight guard, so an early bail
    // cannot strand a permanent inflight marker. The engine is only needed
    // for E2EE attachments; server-side images decode without it.
    let Some(h) = net_handle(state) else { return };
    let engine = if att.encrypted {
        let Some(e) = guard(state).main().and_then(|m| m.engine.clone()) else {
            return;
        };
        Some(e)
    } else {
        None
    };
    let att_id = att.id;
    let tx = mv.image_tx.clone();
    let ctx = ctx.clone();
    {
        let mut st = guard(state);
        let Some(m) = st.main_mut() else { return };
        if !m.img_inflight.insert(att_id) {
            return; // already loading
        }
        m.img_failed.remove(&att_id);
    }

    let state = Arc::clone(state);
    let (key, nonce) = (key_b64.to_string(), nonce_b64.to_string());
    let encrypted = att.encrypted;
    rt.spawn(async move {
        // A previously persisted <id>.thumb short-circuits the pipeline: no
        // presigned GET, no decrypt, no full-resolution decode. A missing
        // or unusable thumb falls through to the pipeline that rewrites it.
        let result = match decode_cached_thumb(h.cache.clone(), att_id).await {
            Some(img) => Ok(img),
            None => match ensure_bytes(&h, att_id).await {
                Ok(stored) => match DECODE_PERMITS.acquire().await {
                    // The permit lives until the join resolves, so at most
                    // MAX_PARALLEL_DECODES full-resolution frames exist at
                    // once.
                    Ok(_permit) => {
                        // spawn_blocking owns its inputs.
                        let engine = engine.clone();
                        let key = key.clone();
                        let nonce = nonce.clone();
                        let cache = h.cache.clone();
                        tokio::task::spawn_blocking(move || {
                            let decoded = if encrypted {
                                let engine =
                                    engine.as_deref().ok_or("crypto engine unavailable")?;
                                decode_thumbnail(engine, &stored, &key, &nonce, att_id)
                            } else {
                                // Server-side image: the stored bytes ARE the image.
                                decode_thumbnail_bytes(&stored, att_id)
                            };
                            // Keep the downscaled result for the next load.
                            if let (Ok(img), Some(cache)) = (&decoded, &cache) {
                                write_cached_thumb(cache, att_id, img);
                            }
                            decoded
                        })
                        .await
                        .map_err(|e| format!("worker: {e}"))
                        .and_then(|r| r)
                    }
                    Err(e) => Err(format!("decode gate: {e}")),
                },
                Err(e) => Err(e),
            },
        };
        {
            let mut st = guard(&state);
            if let Some(m) = st.main_mut() {
                m.img_inflight.remove(&att_id);
                if result.is_err() {
                    m.img_failed.insert(att_id);
                }
            }
        }
        match result {
            Ok(img) => {
                let _ = tx.send(img);
            }
            Err(e) => eprintln!("bysyc: attachment {att_id} image decode failed: {e}"),
        }
        ctx.request_repaint();
    });
}

/// Bring finished background decodes onto the UI thread as textures. Must
/// run on the UI thread (textures cannot be created elsewhere) — the
/// RGBA→pixel conversion already happened on the worker, so this only
/// uploads.
pub fn drain_decoded(ctx: &egui::Context, mv: &mut MainView) {
    while let Ok(img) = mv.image_rx.try_recv() {
        let DecodedImage {
            attachment_id,
            color,
        } = img;
        let tex = ctx.load_texture(
            format!("attachment-{attachment_id}"),
            color,
            egui::TextureOptions::default(),
        );
        mv.image_cache.insert(attachment_id, tex);
    }
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

/// The progress strip above the composer: upload rows on top, Save/Open
/// export rows underneath. Completed uploads vanish; failed ones stay until
/// dismissed; the "x" on an active upload row cancels it at its next
/// checkpoint (best-effort — see [`CANCELLED_UPLOADS`]).
pub fn uploads_ui(ui: &mut egui::Ui, state: &Arc<Mutex<ClientState>>) {
    upload_rows(ui, state);
    file_ops_ui(ui);
}

/// The upload half of [`uploads_ui`].
fn upload_rows(ui: &mut egui::Ui, state: &Arc<Mutex<ClientState>>) {
    let mut dismiss: Option<u64> = None;
    let mut cancel: Option<u64> = None;
    {
        let mut st = guard(state);
        let Some(m) = st.main_mut() else { return };
        m.uploads.retain(|u| u.phase != UploadPhase::Done);
        if m.uploads.is_empty() {
            return;
        }
        for u in &m.uploads {
            let line = match &u.phase {
                UploadPhase::Encrypting => format!("{} — preparing…", u.name),
                UploadPhase::Uploading => format!("{} — uploading…", u.name),
                UploadPhase::Sending => format!("{} — sending…", u.name),
                UploadPhase::Done => format!("{} — done", u.name),
                UploadPhase::Failed(why) => format!("{} — failed: {why}", u.name),
            };
            ui.horizontal(|ui| {
                if matches!(u.phase, UploadPhase::Failed(_)) {
                    ui.colored_label(egui::Color32::RED, line);
                    if ui.small_button("x").clicked() {
                        dismiss = Some(u.id);
                    }
                } else {
                    ui.weak(line);
                    if ui.small_button("x").clicked() {
                        cancel = Some(u.id);
                    }
                }
            });
        }
        if let Some(id) = cancel {
            // Flag the pipeline for its next checkpoint; the row stops
            // being tracked right away.
            request_upload_cancel(id);
            m.uploads.retain(|u| u.id != id);
        }
        if let Some(id) = dismiss {
            m.uploads.retain(|u| u.id != id);
        }
    }
}

/// One attachment message row body (in place of the plain-text line):
/// an image thumbnail or a file chip, plus Save/Open. `fe` is the decrypted
/// File envelope from [`MainState::file_meta`] (keyed by message id).
#[allow(clippy::too_many_arguments)]
pub fn attachment_row(
    ui: &mut egui::Ui,
    state: &Arc<Mutex<ClientState>>,
    rt: &tokio::runtime::Handle,
    ctx: &egui::Context,
    mv: &mut MainView,
    att: &AttachmentMeta,
    fe: &Envelope,
) {
    let Envelope::File {
        name,
        size,
        nonce,
        key,
        ..
    } = fe
    else {
        return;
    };
    let (key, nonce) = (key.clone(), nonce.clone());
    let encrypted = att.encrypted;
    let shown = format!("📎 {name} ({})", human_size(*size));

    // Chip line: icon, name, size, actions — always.
    ui.horizontal(|ui| {
        ui.strong(shown);
        if ui.small_button("Save").clicked() {
            save_attachment(
                state,
                rt,
                ctx,
                att.id,
                att.name.clone(),
                encrypted,
                &key,
                &nonce,
            );
        }
        if ui.small_button("Open").clicked() {
            open_attachment(
                state,
                rt,
                ctx,
                att.id,
                att.name.clone(),
                encrypted,
                &key,
                &nonce,
            );
        }
    });

    if !is_image_name(name) {
        return;
    }

    // Thumbnail / loading / failure states below the chip.
    if let Some(tex) = mv.image_cache.get(&att.id).cloned() {
        mv.touch_image(att.id);
        let rsp = ui.add(
            egui::Image::new(&tex)
                .max_size(egui::Vec2::splat(INLINE_IMAGE_PX))
                .sense(egui::Sense::click()),
        );
        if rsp.clicked() {
            open_popup(state, mv, att.id, fe);
        }
        return;
    }
    let (inflight, failed) = {
        let st = guard(state);
        match st.main() {
            Some(m) => (
                m.img_inflight.contains(&att.id),
                m.img_failed.contains(&att.id),
            ),
            None => return,
        }
    };
    if inflight {
        ui.horizontal(|ui| {
            ui.add(egui::Spinner::new());
            ui.weak("loading…");
        });
        return;
    }
    if failed {
        ui.horizontal(|ui| {
            ui.weak("image unavailable");
            if ui.small_button("retry").clicked() {
                fetch_image(state, rt, mv, ctx, att, &key, &nonce);
            }
        });
        return;
    }
    // Small images load automatically; big ones wait for a click.
    if *size <= AUTO_IMAGE_BYTES {
        fetch_image(state, rt, mv, ctx, att, &key, &nonce);
        ui.horizontal(|ui| {
            ui.add(egui::Spinner::new());
            ui.weak("loading…");
        });
    } else if ui.button("load image").clicked() {
        fetch_image(state, rt, mv, ctx, att, &key, &nonce);
    }
}

/// Everything the lightbox needs from a File envelope, cloned ONCE per
/// open — the old popup re-scanned all of `file_meta` and re-cloned the
/// envelope on every frame the window sat open.
struct Popup {
    /// The `file_meta` key this popup was opened for (stale-check for the
    /// memo).
    msg_id: i64,
    att_id: i64,
    name: String,
    /// Empty key marks the server-side image flow (nothing to decrypt —
    /// see upload_image_and_send).
    key: String,
    nonce: String,
    encrypted: bool,
}

impl Popup {
    /// From a File envelope; `None` for non-File envelopes, which cannot
    /// open a lightbox.
    fn from_envelope(msg_id: i64, fe: &Envelope) -> Option<Popup> {
        let Envelope::File {
            name,
            key,
            nonce,
            attachment_id,
            ..
        } = fe
        else {
            return None;
        };
        Some(Popup {
            msg_id,
            att_id: *attachment_id,
            name: name.clone(),
            key: key.clone(),
            nonce: nonce.clone(),
            encrypted: !key.is_empty(),
        })
    }
}

/// The open lightbox's [`Popup`]. Module-local like [`FILE_OPS`]: it must
/// survive a logout that wipes `MainState` mid-open no differently.
static POPUP: LazyLock<Mutex<Option<Popup>>> = LazyLock::new(|| Mutex::new(None));

fn popup_memo() -> std::sync::MutexGuard<'static, Option<Popup>> {
    POPUP.lock().unwrap_or_else(|p| p.into_inner())
}

/// Open the lightbox for a clicked attachment: one reverse scan resolves
/// the MESSAGE id (the `file_meta` key), which `mv.image_popup` now
/// carries, and the envelope's strings are memoized here so the popup
/// body never touches `file_meta` again while it is open.
fn open_popup(state: &Arc<Mutex<ClientState>>, mv: &mut MainView, att_id: i64, fe: &Envelope) {
    let msg_id = {
        let st = guard(state);
        st.main().and_then(|m| {
            m.file_meta.iter().find_map(|(id, fe)| {
                matches!(fe, Envelope::File { attachment_id, .. } if *attachment_id == att_id)
                    .then_some(*id)
            })
        })
    };
    let Some(msg_id) = msg_id else { return };
    let Some(p) = Popup::from_envelope(msg_id, fe) else {
        return;
    };
    mv.image_popup = Some((msg_id, p.name.clone()));
    *popup_memo() = Some(p);
}

/// Full-size lightbox for a clicked thumbnail: Save / Open / Close.
pub fn image_popup(
    state: &Arc<Mutex<ClientState>>,
    rt: &tokio::runtime::Handle,
    ctx: &egui::Context,
    mv: &mut MainView,
) {
    // `mv.image_popup` carries the MESSAGE id (the `file_meta` key, set at
    // click time by open_popup); borrowed, not cloned, every frame.
    let msg_id = match mv.image_popup.as_ref() {
        Some((id, _)) => *id,
        None => return,
    };
    // Resolve once per open; the guard lives for the frame like
    // file_ops_ui's strip guard.
    let mut memo = popup_memo();
    if memo.as_ref().map(|p| p.msg_id) != Some(msg_id) {
        let found = {
            let st = guard(state);
            st.main().and_then(|m| m.file_meta.get(&msg_id).cloned())
        };
        *memo = found
            .as_ref()
            .and_then(|fe| Popup::from_envelope(msg_id, fe));
    }
    let Some(popup) = memo.as_ref() else {
        mv.image_popup = None; // envelope gone (restarted before decrypt?)
        return;
    };
    let (att_id, name, key, nonce, encrypted) = (
        popup.att_id,
        &popup.name,
        &popup.key,
        &popup.nonce,
        popup.encrypted,
    );
    // Synthetic meta for fetch/save/open (only the id drives them).
    let att = AttachmentMeta {
        id: att_id,
        name: name.clone(),
        size: 0,
        nonce: String::new(),
        encrypted,
    };

    let mut open = true;
    // Fit the lightbox to a large fraction of the screen (not a fixed px
    // cap) so big images stop getting cut off on smaller windows. Resizable
    // lets the user pull it wider/taller; default_size sets the first-frame
    // size before content layout takes over.
    // egui 0.36 exposes the window content rect via InputState, not a
    // Context::screen_rect; inner_rect is the viewport's content area (None
    // on Android/Wayland), so fall back to the legacy px cap there.
    let screen_max = ctx
        .input(|i| i.viewport().inner_rect)
        .map(|r| r.size() * 0.85)
        .unwrap_or(POPUP_IMAGE_PX);
    // ESC intent is stashed here and applied after `.show`, because `.open`
    // already holds `&mut open` for the window's lifetime — the closure can't
    // also borrow `open` mutably. A separate flag sidesteps that.
    let mut esc = false;
    egui::Window::new(popup.name.as_str())
        .id(egui::Id::unique(("attachment_popup", att_id)))
        .open(&mut open)
        .collapsible(false)
        .default_size(screen_max)
        .resizable(true)
        .show(ctx, |ui| {
            // ESC closes the lightbox; consume_key so it doesn't leak to
            // other handlers. We set `esc` (not `open`) here — see the note
            // above; `open` is borrowed by `.open`. The `!open` guard below
            // clears popup state once `esc` is folded back into `open`.
            if ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape)) {
                esc = true;
            }
            if let Some(tex) = mv.image_cache.get(&att_id).cloned() {
                mv.touch_image(att_id);
                // Fit the image to the live window content area minus the
                // Save/Open button row below. Image::max_size preserves
                // aspect ratio and never upscales, so it can't overflow.
                let avail = ui.available_size() - egui::vec2(0.0, 40.0);
                ui.add(egui::Image::new(&tex).max_size(avail));
            } else {
                let (inflight, failed) = {
                    let st = guard(state);
                    st.main()
                        .map(|m| {
                            (
                                m.img_inflight.contains(&att_id),
                                m.img_failed.contains(&att_id),
                            )
                        })
                        .unwrap_or((false, false))
                };
                if inflight {
                    ui.horizontal(|ui| {
                        ui.add(egui::Spinner::new());
                        ui.weak("loading…");
                    });
                } else if failed {
                    ui.weak("image unavailable");
                    if ui.button("retry").clicked() {
                        fetch_image(state, rt, mv, ui.ctx(), &att, key, nonce);
                    }
                } else {
                    ui.weak("loading…");
                    fetch_image(state, rt, mv, ui.ctx(), &att, key, nonce);
                }
            }
            ui.horizontal(|ui| {
                if ui.button("Save").clicked() {
                    save_attachment(
                        state,
                        rt,
                        ui.ctx(),
                        att_id,
                        name.clone(),
                        encrypted,
                        key,
                        nonce,
                    );
                }
                if ui.button("Open").clicked() {
                    open_attachment(
                        state,
                        rt,
                        ui.ctx(),
                        att_id,
                        name.clone(),
                        encrypted,
                        key,
                        nonce,
                    );
                }
            });
        });
    if esc {
        open = false;
    }
    if !open {
        mv.image_popup = None;
    }
}

// ---------------------------------------------------------------------------
// Save/Open export rows (the strip's second half, under the uploads)
// ---------------------------------------------------------------------------

/// Where one Save/Open export is right now; the strip renders it as
/// "name — label…" beside a spinner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FileOpPhase {
    /// Native save dialog is open (worker thread).
    Choosing,
    /// Encrypted-cache read or presigned GET.
    Downloading,
    /// AES-GCM decrypt on a blocking thread.
    Decrypting,
    /// Writing the plaintext to the chosen path (Save).
    Saving,
    /// Writing the temp copy and handing it to the OS opener (Open).
    Opening,
}

impl FileOpPhase {
    fn label(self) -> &'static str {
        match self {
            FileOpPhase::Choosing => "choosing destination…",
            FileOpPhase::Downloading => "downloading…",
            FileOpPhase::Decrypting => "decrypting…",
            FileOpPhase::Saving => "saving…",
            FileOpPhase::Opening => "opening…",
        }
    }
}

/// Terminal states of one export row.
#[derive(Clone, Debug, PartialEq, Eq)]
enum FileOpStatus {
    /// In flight (phase label + spinner).
    Working(FileOpPhase),
    /// Success — lingers [`FILE_OP_DONE_LINGER`] as the confirmation: Save
    /// names the destination it wrote, Open just says it handed the file
    /// off to the OS.
    Done(String),
    /// Terminal failure (dismissible, like a failed upload row).
    Failed(String),
}

/// One Save/Open row of the progress strip.
struct FileOp {
    id: u64,
    name: String,
    status: FileOpStatus,
    /// When the current status was set; expires `Done` rows.
    since: Instant,
}

/// Live Save/Open exports. Module-local on purpose: an export still running
/// when a logout wipes `MainState` (whose `uploads` die with it) must be
/// able to report how it ended, and background tasks address their row by
/// id, not by session.
static FILE_OPS: LazyLock<Mutex<Vec<FileOp>>> = LazyLock::new(|| Mutex::new(Vec::new()));

/// How long a finished export row lingers as its confirmation.
const FILE_OP_DONE_LINGER: Duration = Duration::from_secs(6);

fn file_ops() -> std::sync::MutexGuard<'static, Vec<FileOp>> {
    FILE_OPS.lock().unwrap_or_else(|p| p.into_inner())
}

/// First row state for a fresh export; returns the id its task updates.
fn push_file_op(name: &str, phase: FileOpPhase) -> u64 {
    let id = FILE_OP_SEQ.fetch_add(1, Ordering::Relaxed);
    file_ops().push(FileOp {
        id,
        name: name.to_string(),
        status: FileOpStatus::Working(phase),
        since: Instant::now(),
    });
    id
}

/// `Working` → `Working` (a phase boundary was crossed).
fn set_file_op_phase(id: u64, phase: FileOpPhase) {
    if let Some(op) = file_ops().iter_mut().find(|o| o.id == id) {
        op.status = FileOpStatus::Working(phase);
        op.since = Instant::now();
    }
}

/// `Working` → `Done` (the Save/Open confirmation).
fn finish_file_op(id: u64, msg: String) {
    if let Some(op) = file_ops().iter_mut().find(|o| o.id == id) {
        op.status = FileOpStatus::Done(msg);
        op.since = Instant::now();
    }
}

/// `Working` → `Failed`: red strip row plus the app-wide notice (the error
/// surface Save/Open already had before these rows existed).
fn fail_file_op(state: &Arc<Mutex<ClientState>>, id: u64, context: &str, why: String) {
    let msg = format!("{context}: {why}");
    if let Some(op) = file_ops().iter_mut().find(|o| o.id == id) {
        op.status = FileOpStatus::Failed(msg.clone());
        op.since = Instant::now();
    }
    notice(state, msg);
}

/// Remove a row outright (the user closed the save dialog).
fn drop_file_op(id: u64) {
    file_ops().retain(|o| o.id != id);
}

/// Export rows under the upload rows: spinner while an export runs, a short
/// green confirmation when it lands, red + dismiss when it fails.
fn file_ops_ui(ui: &mut egui::Ui) {
    let mut ops = file_ops();
    ops.retain(|o| {
        !matches!(o.status, FileOpStatus::Done(_)) || o.since.elapsed() < FILE_OP_DONE_LINGER
    });
    if ops.is_empty() {
        return;
    }
    let mut dismiss: Option<u64> = None;
    for op in &*ops {
        ui.horizontal(|ui| match &op.status {
            FileOpStatus::Working(phase) => {
                ui.add(egui::Spinner::new());
                ui.weak(format!("{} — {}", op.name, phase.label()));
            }
            FileOpStatus::Done(msg) => {
                ui.colored_label(egui::Color32::GREEN, format!("{} — {msg}", op.name));
                // Let the row expire on its own, input or no input.
                ui.ctx()
                    .request_repaint_after(FILE_OP_DONE_LINGER.saturating_sub(op.since.elapsed()));
            }
            FileOpStatus::Failed(why) => {
                ui.colored_label(egui::Color32::RED, format!("{} — failed: {why}", op.name));
                if ui.small_button("x").clicked() {
                    dismiss = Some(op.id);
                }
            }
        });
    }
    if let Some(id) = dismiss {
        ops.retain(|o| o.id != id);
    }
}

// ---------------------------------------------------------------------------
// Save / Open (explicit export of plaintext — the only path that ever
// writes decrypted bytes to disk; every phase is a strip row)
// ---------------------------------------------------------------------------

/// Save dialog (std thread — it blocks), then download + (E2EE only)
/// decrypt + write, reported as a strip row: spinner through each phase,
/// then the "saved to …" confirmation or the failure.
#[allow(clippy::too_many_arguments)]
fn save_attachment(
    state: &Arc<Mutex<ClientState>>,
    rt: &tokio::runtime::Handle,
    ctx: &egui::Context,
    attachment_id: i64,
    name: String,
    encrypted: bool,
    key_b64: &str,
    nonce_b64: &str,
) {
    let state = Arc::clone(state);
    let rt = rt.clone();
    let ctx = ctx.clone();
    let (key, nonce) = (key_b64.to_string(), nonce_b64.to_string());
    // The name comes from the sender.
    let name = sanitize_filename(&name);
    let op_id = push_file_op(&name, FileOpPhase::Choosing);
    std::thread::spawn(move || {
        let Some(path) = rfd::FileDialog::new().set_file_name(&name).save_file() else {
            drop_file_op(op_id);
            ctx.request_repaint();
            return;
        };
        ctx.request_repaint();
        rt.spawn(async move {
            let result = match materialize(
                &ctx,
                op_id,
                &state,
                attachment_id,
                encrypted,
                &key,
                &nonce,
            )
            .await
            {
                Ok(bytes) => {
                    set_file_op_phase(op_id, FileOpPhase::Saving);
                    ctx.request_repaint();
                    let shown = path.display().to_string();
                    match tokio::task::spawn_blocking(move || {
                        std::fs::write(&path, &bytes).map_err(|e| format!("write: {e}"))
                    })
                    .await
                    {
                        Ok(Ok(())) => Ok(shown),
                        Ok(Err(e)) => Err(e),
                        Err(e) => Err(format!("worker: {e}")),
                    }
                }
                Err(e) => Err(e),
            };
            match result {
                Ok(shown) => finish_file_op(op_id, format!("saved to {shown}")),
                Err(e) => fail_file_op(&state, op_id, "save failed", e),
            }
            ctx.request_repaint();
        });
    });
}

/// Download + (E2EE only) decrypt to a temp path and hand it to the OS
/// opener — every phase, including the opener's own verdict, is a strip
/// row.
#[allow(clippy::too_many_arguments)]
fn open_attachment(
    state: &Arc<Mutex<ClientState>>,
    rt: &tokio::runtime::Handle,
    ctx: &egui::Context,
    attachment_id: i64,
    name: String,
    encrypted: bool,
    key_b64: &str,
    nonce_b64: &str,
) {
    let state = Arc::clone(state);
    let ctx = ctx.clone();
    let name = sanitize_filename(&name);
    let (key, nonce) = (key_b64.to_string(), nonce_b64.to_string());
    let op_id = push_file_op(&name, FileOpPhase::Downloading);
    rt.spawn(async move {
        let result =
            match materialize(&ctx, op_id, &state, attachment_id, encrypted, &key, &nonce).await {
                Ok(bytes) => {
                    set_file_op_phase(op_id, FileOpPhase::Opening);
                    ctx.request_repaint();
                    match tokio::task::spawn_blocking(move || {
                        write_temp_open(&name, &bytes).and_then(|path| open_with_os(&path))
                    })
                    .await
                    {
                        Ok(r) => r,
                        Err(e) => Err(format!("worker: {e}")),
                    }
                }
                Err(e) => Err(e),
            };
        match result {
            Ok(()) => finish_file_op(op_id, "opened".into()),
            Err(e) => fail_file_op(&state, op_id, "open failed", e),
        }
        ctx.request_repaint();
    });
}

/// Write the plaintext for Open where only this OS account can read it: a
/// fresh private directory per call, under a name nobody can predict.
fn write_temp_open(name: &str, bytes: &[u8]) -> Result<PathBuf, String> {
    use std::io::Write as _;
    let dir = std::env::temp_dir().join(format!("bysyc-open-{}", random_hex32()));
    create_private_dir(&dir)?;
    let path = dir.join(sanitize_filename(name));
    create_private_file(&path)
        .and_then(|mut file| file.write_all(bytes))
        .map_err(|e| format!("write: {e}"))?;
    Ok(path)
}

/// Hand a path to the OS opener and wait just long enough to learn whether
/// it actually took: a missing `xdg-open` or an app that refuses the file
/// is a user-visible failure, not a terminal-only one.
fn open_with_os(path: &std::path::Path) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = std::process::Command::new("open");
        c.arg(path);
        c
    };
    #[cfg(target_os = "windows")]
    let mut cmd = {
        let mut c = std::process::Command::new("cmd");
        c.arg("/C").arg("start").arg("").arg(path);
        c
    };
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let mut cmd = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(path);
        c
    };
    let status = cmd
        .status()
        .map_err(|e| format!("OS opener failed to start: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("OS opener exited with {status}"))
    }
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

/// Longest filename in bytes; common filesystems stop at 255.
const MAX_NAME_BYTES: usize = 200;

/// Make a sender-supplied filename safe as a single path component, for the
/// screen, and for the Windows opener's command line.
fn sanitize_filename(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        let c = match c {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '&' | '^' | '%' | '!' => '_',
            c if c.is_control() => '_',
            // Text direction marks can disguise the extension.
            '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => {
                continue;
            }
            c => c,
        };
        if out.len() + c.len_utf8() > MAX_NAME_BYTES {
            break;
        }
        out.push(c);
    }
    let out = out.trim_matches(|c: char| c == '.' || c.is_whitespace());
    if out.is_empty() {
        "attachment".into()
    } else {
        out.to_string()
    }
}

/// Did the session that spawned this task survive (no logout/re-login)?
fn session_alive(state: &Arc<Mutex<ClientState>>, generation: u64) -> bool {
    let st = guard(state);
    matches!(st.phase, Phase::LoggedIn(_)) && st.ws_generation == generation
}

fn set_upload(state: &Arc<Mutex<ClientState>>, id: u64, f: impl FnOnce(&mut UploadStatus)) {
    let mut st = guard(state);
    if let Some(m) = st.main_mut() {
        set_upload_on(m, id, f);
    }
}

fn set_upload_on(m: &mut MainState, id: u64, f: impl FnOnce(&mut UploadStatus)) {
    if let Some(u) = m.uploads.iter_mut().find(|u| u.id == id) {
        f(u);
    }
}

fn fail_upload(state: &Arc<Mutex<ClientState>>, id: u64, why: String) {
    clear_upload_cancel(id);
    let mut st = guard(state);
    if let Some(m) = st.main_mut() {
        set_upload_on(m, id, |u| u.phase = UploadPhase::Failed(why));
    }
}

fn drop_upload(state: &Arc<Mutex<ClientState>>, id: u64) {
    clear_upload_cancel(id);
    let mut st = guard(state);
    if let Some(m) = st.main_mut() {
        m.uploads.retain(|u| u.id != id);
    }
}

fn remove_temp(state: &Arc<Mutex<ClientState>>, ch: i64, temp: i64) {
    let mut st = guard(state);
    if let Some(m) = st.main_mut()
        && let Some(v) = m.messages.get_mut(&ch)
    {
        v.retain(|x| x.id != temp);
    }
}

fn notice(state: &Arc<Mutex<ClientState>>, msg: String) {
    if let Some(m) = guard(state).main_mut() {
        m.notice = Some(msg);
    }
}

// -- Upload cancellation ------------------------------------------------------

/// Flag an in-flight upload as cancelled (the strip's "x" on an active
/// row); the running pipeline notices at its next checkpoint.
fn request_upload_cancel(id: u64) {
    CANCELLED_UPLOADS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(id);
}

/// Has the user cancelled this upload?
fn upload_cancelled(id: u64) -> bool {
    CANCELLED_UPLOADS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .contains(&id)
}

/// Terminal-path tidy-up so the flag set never outlives its upload (the
/// three funnels are `fail_upload`, `drop_upload`, and the Done phase).
fn clear_upload_cancel(id: u64) {
    CANCELLED_UPLOADS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .remove(&id);
}

/// Cancel checkpoint for the send pipeline: when the strip's "x" flagged
/// this upload, consume the flag, pull any optimistic row, and stop
/// tracking the upload. `true` = caller returns without sending anything.
fn upload_stopped(state: &Arc<Mutex<ClientState>>, id: u64, ch: i64, temp: i64) -> bool {
    if !upload_cancelled(id) {
        return false;
    }
    remove_temp(state, ch, temp);
    drop_upload(state, id); // clears the flag too
    true
}

// ---------------------------------------------------------------------------
// Tests (pure logic; GUI paths are compile-checked)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitized_names_are_single_path_components() {
        assert_eq!(sanitize_filename("cat.png"), "cat.png");
        assert_eq!(sanitize_filename("photo 2.JPG"), "photo 2.JPG");
        // Path separators and friends neutralized, edge dots trimmed.
        assert_eq!(sanitize_filename("../../etc/passwd"), "_.._etc_passwd");
        assert_eq!(sanitize_filename("a/b\\c:d"), "a_b_c_d");
        assert_eq!(sanitize_filename("..hidden.."), "hidden");
        // Nothing the Windows command line would act on.
        assert_eq!(sanitize_filename("a&calc.txt"), "a_calc.txt");
        // No disguised extension, no control characters.
        assert_eq!(sanitize_filename("photo\u{202e}gnp.exe"), "photognp.exe");
        assert_eq!(sanitize_filename("a\nb"), "a_b");
        // No panics on weird input; length capped in bytes.
        assert_eq!(sanitize_filename(&"x".repeat(500)).len(), 200);
        assert_eq!(sanitize_filename(&"é".repeat(500)).len(), 200);
        for empty in ["", "..", " . "] {
            assert_eq!(sanitize_filename(empty), "attachment");
        }
    }

    #[test]
    fn cache_paths_are_stable_per_attachment() {
        let cache = Path::new("cache");
        assert_eq!(cache_path(cache, 7), Path::new("cache/7"));
        assert_ne!(cache_path(cache, 7), cache_path(cache, 8));
    }

    /// Opening a file never reuses a path, and only we can read it.
    #[test]
    fn opened_files_are_private_and_unique() {
        let a = write_temp_open("../a.txt", b"one").unwrap();
        let b = write_temp_open("../a.txt", b"two").unwrap();
        assert_ne!(a, b);
        assert_eq!(std::fs::read(&a).unwrap(), b"one");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&a), 0o600);
            assert_eq!(mode(a.parent().unwrap()), 0o700);
        }
        for path in [a, b] {
            std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
        }
    }

    /// A few bytes claiming a huge canvas are refused, not allocated.
    #[test]
    fn oversized_images_are_refused_before_decoding() {
        let header = |width: u32, height: u32| {
            let mut bmp = b"BM".to_vec();
            bmp.extend([0; 8]);
            bmp.extend(54u32.to_le_bytes()); // pixel data offset
            bmp.extend(40u32.to_le_bytes()); // header size
            bmp.extend(width.to_le_bytes());
            bmp.extend(height.to_le_bytes());
            bmp.extend([1, 0, 24, 0]); // planes, bits per pixel
            bmp.extend([0; 24]);
            bmp
        };
        for (w, h) in [(30_000, 1), (16_000, 16_000)] {
            let err = decode_image(&header(w, h)).unwrap_err();
            assert!(err.contains("limit") || err.contains("too large"), "{err}");
        }
    }

    #[test]
    fn presigned_urls_tolerate_relative_forms() {
        assert_eq!(
            absolute("http://x", "https://cdn/y?sig=1"),
            "https://cdn/y?sig=1"
        );
        assert_eq!(absolute("http://x", "http://cdn/y"), "http://cdn/y");
        assert_eq!(absolute("http://x/", "/z"), "http://x/z");
        assert_eq!(absolute("http://x", "z"), "http://x/z");
    }

    #[test]
    fn file_op_rows_track_their_lifecycle() {
        // Working → Working → Done/Failed → dropped, addressed by id.
        let id = push_file_op("report.pdf", FileOpPhase::Choosing);
        set_file_op_phase(id, FileOpPhase::Downloading);
        {
            let ops = file_ops();
            let op = ops.iter().find(|o| o.id == id).unwrap();
            assert_eq!(op.status, FileOpStatus::Working(FileOpPhase::Downloading));
        }
        fail_file_op(
            &Arc::new(Mutex::new(ClientState::new())),
            id,
            "open failed",
            "HTTP 404".into(),
        );
        {
            let ops = file_ops();
            let op = ops.iter().find(|o| o.id == id).unwrap();
            assert_eq!(
                op.status,
                FileOpStatus::Failed("open failed: HTTP 404".into())
            );
        }
        finish_file_op(id, "saved to /tmp/x".into());
        {
            let ops = file_ops();
            let op = ops.iter().find(|o| o.id == id).unwrap();
            assert_eq!(op.status, FileOpStatus::Done("saved to /tmp/x".into()));
        }
        drop_file_op(id);
        assert!(file_ops().iter().all(|o| o.id != id));
    }

    #[test]
    fn upload_cancel_flags_round_trip() {
        // An id no real upload can reach, so parallel tests never collide.
        let id = 1 << 62;
        request_upload_cancel(id);
        assert!(upload_cancelled(id));
        clear_upload_cancel(id);
        assert!(!upload_cancelled(id));
    }

    #[test]
    fn random_image_names_are_opaque_webp() {
        let a = random_image_name();
        let b = random_image_name();
        assert_ne!(a, b, "8 random bytes must not repeat");
        for n in [a, b] {
            let hex = n
                .strip_prefix("img_")
                .unwrap()
                .strip_suffix(".webp")
                .unwrap();
            assert_eq!(hex.len(), 16, "16 hex chars: {n}");
            assert!(
                hex.chars()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
                "lowercase hex only: {n}"
            );
        }
    }

    #[test]
    fn pngs_reencode_to_webp_and_non_images_do_not() {
        use image::ImageEncoder;
        let img = image::DynamicImage::ImageRgb8(image::RgbImage::from_pixel(
            4,
            4,
            image::Rgb([200u8, 10, 10]),
        ));
        let mut png = Vec::new();
        image::codecs::png::PngEncoder::new(&mut png)
            .write_image(img.as_bytes(), 4, 4, image::ExtendedColorType::Rgb8)
            .unwrap();
        let webp_bytes = maybe_webp(&png).expect("png qualifies for the image flow");
        // RIFF container header at 0..4, WEBP magic at 8..12 — what the
        // server will validate on POST /attachments/image.
        assert_eq!(&webp_bytes[0..4], b"RIFF");
        assert_eq!(&webp_bytes[8..12], b"WEBP");
        // (WebP may legitimately exceed the PNG for tiny inputs; the
        // contract sends the WebP regardless of relative size.)
        assert!(maybe_webp(b"definitely not an image").is_none());
    }

    #[test]
    fn big_inputs_are_downscaled_small_ones_pass_through() {
        let encode = |w: u32, h: u32| {
            use image::ImageEncoder;
            let img = image::DynamicImage::ImageRgb8(image::RgbImage::from_pixel(
                w,
                h,
                image::Rgb([200u8, 10, 10]),
            ));
            let mut png = Vec::new();
            image::codecs::png::PngEncoder::new(&mut png)
                .write_image(img.as_bytes(), w, h, image::ExtendedColorType::Rgb8)
                .unwrap();
            png
        };
        // A 3000×2000 input (6 MP) ships bounded at ≤ MAX_SEND_PX with its
        // aspect ratio kept.
        let webp = maybe_webp(&encode(3000, 2000)).expect("re-encodes");
        let decoded = image::load_from_memory(&webp).unwrap();
        assert!(decoded.width() <= MAX_SEND_PX && decoded.height() <= MAX_SEND_PX);
        let longest = decoded.width().max(decoded.height());
        assert_eq!(longest, MAX_SEND_PX, "big inputs hit the cap");
        let (w, h) = (decoded.width() as f32, decoded.height() as f32);
        assert!((w / h - 1.5).abs() < 0.02, "aspect kept: {w}x{h}");
        // Small inputs pass through untouched.
        let webp = maybe_webp(&encode(64, 48)).expect("re-encodes");
        let decoded = image::load_from_memory(&webp).unwrap();
        assert_eq!((decoded.width(), decoded.height()), (64, 48));
    }

    #[test]
    fn animated_gifs_keep_the_encrypted_flow_but_single_frames_convert() {
        let frame = |r: u8| {
            image::Frame::new(image::RgbaImage::from_pixel(
                4,
                4,
                image::Rgba([r, 0, 0, 255]),
            ))
        };
        let mut animated = Vec::new();
        image::codecs::gif::GifEncoder::new(&mut animated)
            .encode_frames(vec![frame(40), frame(200)])
            .unwrap();
        assert!(is_animated_gif(&animated));
        assert!(
            maybe_webp(&animated).is_none(),
            "animated gif falls back to the E2EE flow"
        );

        let mut single = Vec::new();
        image::codecs::gif::GifEncoder::new(&mut single)
            .encode_frames(vec![frame(200)])
            .unwrap();
        assert!(!is_animated_gif(&single));
        assert!(maybe_webp(&single).is_some(), "single-frame gif converts");
    }
}
