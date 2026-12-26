//! Catching up on Messages the gateway could not push: after every connect
//! each visible channel is paged backwards from its newest Message until it
//! meets what is already held.
//!
//! One pass is bounded ([`MAX_PAGES`]). What it leaves out is recorded as a
//! gap in the store, in the same transaction as the page above it, so an
//! interruption never hides a hole. The chat view shows nothing below the
//! newest gap; scrolling up ([`load_older`]) or a later connect closes it.
//!
//! Pages go through [`Store::commit_history`], then the crypto worker
//! decrypts the new rows behind the mailbox that carries their keys.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bysyc_common::protocol::ChannelKind;
use eframe::egui::Context;

use crate::net::{Net, NetError, jittered};
use crate::state::{ClientState, MainState, guard, stage_backfill};
use crate::store::{HistoryCommit, Store};

/// Messages per request; the Instance serves at most this many.
const PAGE: u32 = 100;
/// Pages fetched per channel and pass.
const MAX_PAGES: usize = 5;
/// Tries per channel before leaving it to the next connect (or to the user
/// opening it).
const MAX_ATTEMPTS: u32 = 5;
/// The Instance starts forwarding a channel's events moments after `Ready`.
/// Requesting pages right away could miss a Message sent in between.
const SETTLE: Duration = Duration::from_millis(300);

/// Which channels hold everything up to now, valid for one connection.
#[derive(Debug, Default)]
pub struct Caught {
    /// Id of the current connection, unique per process; `None` offline.
    pub connection: Option<u64>,
    pub channels: HashSet<i64>,
    /// Messages deleted during this connection. A page requested before the
    /// deletion can still list them.
    pub deleted: HashSet<i64>,
}

/// Everything a history request needs.
#[derive(Clone)]
pub struct History {
    pub state: Arc<Mutex<ClientState>>,
    pub store: Arc<Mutex<Store>>,
    pub ctx: Context,
    pub net: Net,
}

impl History {
    /// Bring every visible channel up to date, one request at a time, the
    /// open channel first. `new_device`: this store has never seen the
    /// world, so old history is not news.
    pub async fn catch_up(self, connection: u64, new_device: bool) {
        tokio::time::sleep(SETTLE).await;
        let Some(channels) = guard(&self.state).main().map(visible_channels) else {
            return;
        };
        for channel in channels {
            let mut wait = Duration::from_secs(2);
            for _ in 0..MAX_ATTEMPTS {
                match self.sync(connection, channel, new_device).await {
                    Ok(()) => break,
                    // Offline, busy or rate limited: this can pass.
                    Err(e) if e.is_session_end() => return,
                    Err(e) if e.is_transient() => {
                        tokio::time::sleep(jittered(wait)).await;
                        wait *= 2;
                    }
                    // Gone, or not ours to read any more.
                    Err(_) => break,
                }
            }
        }
    }

    /// Bring one channel up to date.
    pub async fn sync(
        &self,
        connection: u64,
        channel: i64,
        new_device: bool,
    ) -> Result<(), NetError> {
        let mut before = None;
        let mut news_above = None;
        for _ in 0..MAX_PAGES {
            let first = before.is_none();
            let current = |m: &MainState| m.history.connection == Some(connection);
            let publish = |m: &mut MainState, done: &HistoryCommit| {
                if first {
                    news_above = match done.synced_to {
                        None if new_device => None,
                        mark => Some(mark.unwrap_or(0)),
                    };
                }
                let me = m.account.id;
                if news_above
                    .is_some_and(|mark| done.fresh.iter().any(|&(id, by)| id > mark && by != me))
                    && !m.is_selected_channel(channel)
                {
                    m.unread.insert(channel);
                }
            };
            let Some(done) = self.fetch(channel, before, current, publish).await? else {
                return Ok(()); // the connection this pass belongs to is over
            };
            match done.floor {
                Some(floor) => before = Some(floor),
                None => break,
            }
        }
        Ok(())
    }

    /// Fetch the page above `before` (scrolling up). Offline, whatever is
    /// stored locally is shown instead.
    pub async fn load_older(&self, channel: i64, before: i64) -> Result<(), NetError> {
        let session = guard(&self.state).ws_generation;
        let result = self.fetch(channel, Some(before), |_| true, |_, _| {}).await;
        let mut st = guard(&self.state);
        if result.is_err()
            && st.ws_generation == session
            && let Some(m) = st.main_mut()
        {
            let local = guard(&self.store).messages_for(channel, Some(before), PAGE);
            if !local.is_empty() {
                m.merge_messages(channel, local);
                return Ok(());
            }
        }
        result.map(|_| ())
    }

    /// Fetch and store one page, then publish it. `None` when the session
    /// ended or `still_wanted` says the answer came too late.
    async fn fetch(
        &self,
        channel: i64,
        before: Option<i64>,
        still_wanted: impl Fn(&MainState) -> bool,
        publish: impl FnOnce(&mut MainState, &HistoryCommit),
    ) -> Result<Option<HistoryCommit>, NetError> {
        let session = guard(&self.state).ws_generation;
        let held = guard(&self.store).held_ids(channel, before);
        let mut page = self.net.channel_messages(channel, before, PAGE).await?;
        page.messages
            .retain(|m| m.channel_id == channel && before.is_none_or(|b| m.id < b));

        let done = {
            // Committed under the state lock: a connection that ends now
            // must not see this page move the channel's mark afterwards.
            let mut st = guard(&self.state);
            if st.ws_generation != session {
                return Ok(None);
            }
            let Some(m) = st.main_mut().filter(|m| still_wanted(m)) else {
                return Ok(None);
            };
            page.messages
                .retain(|msg| !m.history.deleted.contains(&msg.id));
            let store = guard(&self.store);
            let done = store
                .commit_history(channel, before, &held, &page)
                .map_err(|e| NetError::Local(format!("storing history: {e}")))?;
            for &id in &done.removed {
                m.remove_message(channel, id);
            }
            if let Some(floor) = done.floor {
                m.forget_below(channel, floor);
            }
            if m.loaded.contains(&channel) {
                // From the store, which knows what was deleted here.
                m.merge_messages(channel, store.messages_for(channel, before, PAGE));
            }
            m.has_more
                .insert(channel, page.has_more || done.floor.is_some());
            if before.is_none() {
                m.history.channels.insert(channel);
            }
            publish(m, &done);
            done
        };
        if !done.fresh.is_empty() {
            stage_backfill(&self.state, &self.store, &self.ctx, channel);
        }
        self.ctx.request_repaint();
        Ok(Some(done))
    }
}

/// Text channels and DMs, the selected one first.
fn visible_channels(m: &MainState) -> Vec<i64> {
    let mut channels: Vec<i64> = m
        .dms
        .iter()
        .map(|d| d.channel.id)
        .chain(
            m.guilds
                .iter()
                .flat_map(|g| &g.channels)
                .filter(|c| c.kind == ChannelKind::Text)
                .map(|c| c.id),
        )
        .collect();
    channels.sort_by_key(|&c| !m.is_selected_channel(c));
    channels
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::Sessions;
    use crate::testing::{DM, Stub, Tmp, api_error, client, eventually, message};
    use bysyc_common::protocol::ErrorCode;

    /// Sign in and wait for the first catch-up.
    async fn signed_in(stub: &Stub, dir: &Tmp) -> (Sessions, Arc<Mutex<Store>>) {
        let ann = client(dir);
        ann.sign_in(stub.credentials("ann")).await;
        eventually("catch-up", || caught_up(&ann)).await;
        let store = guard(&ann.state).store.clone().unwrap();
        (ann, store)
    }

    fn caught_up(client: &Sessions) -> bool {
        guard(&client.state)
            .main()
            .is_some_and(|m| m.history.channels.contains(&DM))
    }

    fn unread(client: &Sessions) -> bool {
        guard(&client.state).main().unwrap().unread.contains(&DM)
    }

    fn held(store: &Arc<Mutex<Store>>) -> Vec<i64> {
        let store = guard(store);
        store
            .messages_for(DM, None, 10_000)
            .iter()
            .map(|m| m.id)
            .collect()
    }

    /// Lose the connection, change history meanwhile, wait for the resync.
    async fn while_offline(ann: &Sessions, stub: &Stub, change: impl FnOnce(&Stub)) {
        // The refused upgrade keeps the client away while we work.
        stub.fail("GET /ws", 503, "");
        stub.close(1001);
        eventually("disconnect", || !caught_up(ann)).await;
        change(stub);
        eventually("resync", || caught_up(ann)).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn missed_messages_and_deletions_arrive_after_a_reconnect() {
        let (stub, dir) = (Stub::start().await, Tmp::new("missed"));
        stub.facts()
            .messages
            .extend((1..=5).map(|i| (i, message(i))));
        let (ann, store) = signed_in(&stub, &dir).await;
        assert_eq!(held(&store), [1, 2, 3, 4, 5]);
        assert!(!unread(&ann), "old history on a new device is not news");

        while_offline(&ann, &stub, |stub| {
            let mut facts = stub.facts();
            facts.messages.remove(&3);
            facts.messages.extend((6..=250).map(|i| (i, message(i))));
        })
        .await;
        // The channel counts as caught up after its first page; the rest of
        // the gap follows.
        let expected: Vec<i64> = (1..=250).filter(|&i| i != 3).collect();
        eventually("every page", || held(&store) == expected).await;
        assert!(unread(&ann));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn deletions_alone_are_not_news() {
        let (stub, dir) = (Stub::start().await, Tmp::new("deletion"));
        stub.facts()
            .messages
            .extend((1..=5).map(|i| (i, message(i))));
        let (ann, store) = signed_in(&stub, &dir).await;
        while_offline(&ann, &stub, |stub| {
            stub.facts().messages.remove(&5);
        })
        .await;
        assert_eq!(held(&store), [1, 2, 3, 4]);
        assert!(!unread(&ann));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_page_from_before_a_deletion_does_not_bring_it_back() {
        let (stub, dir) = (Stub::start().await, Tmp::new("ghost"));
        let (ann, store) = signed_in(&stub, &dir).await;
        stub.delete(2);
        eventually("the deletion", || {
            guard(&ann.state)
                .main()
                .unwrap()
                .history
                .deleted
                .contains(&2)
        })
        .await;
        // The answer still lists it, as if sent before the deletion.
        stub.facts()
            .messages
            .extend((1..=3).map(|i| (i, message(i))));
        let history = History {
            state: ann.state.clone(),
            store: store.clone(),
            ctx: ann.ctx.clone(),
            net: crate::session::saved_net(&store).unwrap(),
        };
        history.load_older(DM, 100).await.unwrap();
        assert_eq!(held(&store), [1, 3]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_long_absence_is_bounded_and_scrolling_closes_the_gap() {
        let (stub, dir) = (Stub::start().await, Tmp::new("bounded"));
        stub.facts()
            .messages
            .extend((1..=5).map(|i| (i, message(i))));
        let (ann, store) = signed_in(&stub, &dir).await;
        let pages = stub.count("GET /channels/10/messages");
        while_offline(&ann, &stub, |stub| {
            let missed = (6..=1000).map(|i| (i, message(i)));
            stub.facts().messages.extend(missed);
        })
        .await;
        let newest: Vec<i64> = (501..=1000).collect();
        eventually("the bounded pass", || held(&store) == newest).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(stub.count("GET /channels/10/messages"), pages + MAX_PAGES);
        assert_eq!(held(&store), newest, "nothing below the gap is shown");

        let net = crate::session::saved_net(&store).unwrap();
        let history = History {
            state: ann.state.clone(),
            store: store.clone(),
            ctx: ann.ctx.clone(),
            net,
        };
        for _ in 0..5 {
            let before = held(&store)[0];
            history.load_older(DM, before).await.unwrap();
        }
        assert_eq!(held(&store), (1..=1000).collect::<Vec<_>>());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn live_messages_during_the_catch_up_leave_no_hole() {
        let (stub, dir) = (Stub::start().await, Tmp::new("race"));
        stub.facts()
            .messages
            .extend((1..=5).map(|i| (i, message(i))));
        let (ann, store) = signed_in(&stub, &dir).await;
        stub.fail("GET /ws", 503, "");
        stub.close(1001);
        eventually("disconnect", || !caught_up(&ann)).await;
        stub.facts()
            .messages
            .extend((6..=150).map(|i| (i, message(i))));
        // The first page request fails, so live messages arrive (enough to be
        // stored at once) before any page tells what came in between.
        let page = "GET /channels/10/messages";
        stub.fail(page, 429, api_error(ErrorCode::RateLimited));
        let requests = stub.count(page);
        eventually("page request", || stub.count(page) > requests).await;
        (151..=190).for_each(|id| stub.say(id));
        eventually("everything once", || {
            held(&store) == (1..=190).collect::<Vec<_>>()
        })
        .await;
        assert!(unread(&ann));
    }
}
