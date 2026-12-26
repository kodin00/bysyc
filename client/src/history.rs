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

/// Which channels hold everything up to now, valid for one connection.
#[derive(Debug, Default)]
pub struct Caught {
    /// Id of the current connection, unique per process; `None` offline.
    pub connection: Option<u64>,
    pub channels: HashSet<i64>,
    /// Channels whose new Messages the gateway pushes to us: those in `Ready`
    /// and those announced since. Only from there on nothing is missed.
    pub pushed: HashSet<i64>,
    /// Newly in `pushed`, waiting for their first [`History::sync`]; with
    /// whether what they already hold is news.
    pub announced: Vec<(i64, bool)>,
    /// Channels in none of our lists that a Message arrived in, to look up;
    /// and all those looked up.
    pub unlisted: Vec<i64>,
    pub looked_up: HashSet<i64>,
    /// Messages deleted during this connection. A page requested before the
    /// deletion can still list them.
    pub deleted: HashSet<i64>,
}

impl Caught {
    /// State of a new connection whose `Ready` listed `channels`.
    pub fn connected(connection: u64, channels: Vec<i64>) -> Caught {
        Caught {
            connection: Some(connection),
            pushed: channels.into_iter().collect(),
            ..Caught::default()
        }
    }

    /// The Instance announced a channel, so it pushes what is said there.
    pub fn announce(&mut self, channel: i64, news: bool) {
        if self.pushed.insert(channel) {
            self.announced.push((channel, news));
        }
    }

    /// A Message arrived in a channel nobody told us about.
    pub fn look_up(&mut self, channel: i64) {
        if self.looked_up.insert(channel) {
            self.unlisted.push(channel);
        }
    }

    /// We are not in this channel any more. Should it come back, it has to
    /// be caught up again.
    pub fn retract(&mut self, channel: i64) {
        self.pushed.remove(&channel);
        self.channels.remove(&channel);
        self.announced.retain(|&(c, _)| c != channel);
    }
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
    /// Bring `channels` up to date, one request at a time. See
    /// [`History::sync`] for `all_old`.
    pub async fn catch_up(self, connection: u64, channels: Vec<i64>, all_old: bool) {
        for channel in channels {
            let mut wait = Duration::from_secs(2);
            for _ in 0..MAX_ATTEMPTS {
                match self.sync(connection, channel, all_old).await {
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

    /// Bring one channel up to date. `all_old`: what a channel never synced
    /// before holds is not news (a new device, a Guild just joined).
    pub async fn sync(&self, connection: u64, channel: i64, all_old: bool) -> Result<(), NetError> {
        let mut before = None;
        let mut news_above = None;
        for _ in 0..MAX_PAGES {
            let first = before.is_none();
            let current = |m: &MainState| m.history.connection == Some(connection);
            let publish = |m: &mut MainState, done: &HistoryCommit| {
                if first {
                    news_above = match done.synced_to {
                        // 0: not one message known to be received.
                        None | Some(0) if all_old => None,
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
        let (session, pushed) = {
            let st = guard(&self.state);
            let pushed = |m: &MainState| m.history.pushed.contains(&channel);
            (st.ws_generation, st.main().is_some_and(pushed))
        };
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
            // What was said before pushes began may be missing from a page
            // requested before that.
            if before.is_none() && pushed && m.history.pushed.contains(&channel) {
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
pub fn visible_channels(m: &MainState) -> Vec<i64> {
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
    use crate::testing::{
        DM, PEER, Stub, Tmp, api_error, client, dm, eventually, message, message_in,
    };
    use bysyc_common::protocol::{ChannelInfo, ErrorCode, GuildInfo, WsServerBody};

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
        held_in(store, DM)
    }

    fn held_in(store: &Arc<Mutex<Store>>, channel: i64) -> Vec<i64> {
        let store = guard(store);
        store
            .messages_for(channel, None, 10_000)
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

    fn main<T>(client: &Sessions, f: impl FnOnce(&mut MainState) -> T) -> T {
        f(guard(&client.state).main_mut().unwrap())
    }

    /// The DM is on screen before the gateway pushes what is said in it.
    #[tokio::test(flavor = "multi_thread")]
    async fn what_was_said_before_a_channel_is_announced_is_not_missed() {
        const NEW: i64 = 11;
        let (stub, dir) = (Stub::start().await, Tmp::new("announced"));
        let (ann, store) = signed_in(&stub, &dir).await;
        let missed = |ids: std::ops::RangeInclusive<i64>| {
            let messages = ids.map(|i| (i, message_in(NEW, i)));
            stub.facts().messages.extend(messages);
        };
        missed(1..=5);
        let connection = main(&ann, |m| {
            m.dms.push(dm(NEW, 8));
            m.history.connection.unwrap()
        });
        let history = History {
            state: ann.state.clone(),
            store: store.clone(),
            ctx: ann.ctx.clone(),
            net: crate::session::saved_net(&store).unwrap(),
        };
        history.sync(connection, NEW, true).await.unwrap();
        assert_eq!(held_in(&store, NEW), [1, 2, 3, 4, 5]);

        missed(6..=155);
        stub.say_in(NEW, 156);
        stub.send(WsServerBody::DmOpened { dm: dm(NEW, 8) });
        eventually("everything", || {
            held_in(&store, NEW) == (1..=156).collect::<Vec<_>>()
        })
        .await;
        assert!(main(&ann, |m| m.history.channels.contains(&NEW)));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_new_dm_is_listed_and_fetched_once() {
        const NEW: i64 = 11;
        let (stub, dir) = (Stub::start().await, Tmp::new("dm-opened"));
        let (ann, store) = signed_in(&stub, &dir).await;
        stub.facts().messages.insert(1, message_in(NEW, 1));
        let mut opened = dm(NEW, 8);
        opened.peer.identity_key = "key of 8".into();
        opened.peer.online = true;
        for _ in 0..2 {
            stub.send(WsServerBody::DmOpened { dm: opened.clone() });
        }
        eventually("history", || held_in(&store, NEW) == [1]).await;
        stub.say_in(NEW, 2);
        eventually("live", || held_in(&store, NEW) == [1, 2]).await;
        main(&ann, |m| {
            assert_eq!(m.dms.iter().filter(|d| d.channel.id == NEW).count(), 1);
            assert_eq!(m.trust.key(8), Some("key of 8"));
            assert!(m.online.contains(&8) && m.unread.contains(&NEW));
        });
        assert_eq!(stub.count("GET /channels/11/messages"), 1);
        assert_eq!(stub.count("GET /dms"), 0);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_message_in_an_unlisted_dm_brings_the_dm() {
        const NEW: i64 = 11;
        let (stub, dir) = (Stub::start().await, Tmp::new("unlisted"));
        let (ann, store) = signed_in(&stub, &dir).await;
        {
            let mut facts = stub.facts();
            facts.dms.extend([dm(NEW, 8), dm(12, 9)]);
            facts.messages.insert(1, message_in(NEW, 1));
        }
        stub.fail("GET /dms", 503, "");
        stub.say_in(NEW, 2);
        eventually("a try", || stub.count("GET /dms") == 1).await;
        eventually("the end of it", || {
            main(&ann, |m| m.history.looked_up.is_empty())
        })
        .await;
        (3..=5).for_each(|id| stub.say_in(NEW, id));
        eventually("everything", || held_in(&store, NEW) == [1, 2, 3, 4, 5]).await;
        let dms: Vec<i64> = main(&ann, |m| m.dms.iter().map(|d| d.channel.id).collect());
        assert_eq!(dms, [DM, NEW], "12 was not announced");
        assert_eq!(stub.count("GET /dms"), 2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn guild_channels_are_caught_up_whenever_they_are_announced() {
        let channel = |id| ChannelInfo {
            id,
            guild_id: Some(20),
            kind: ChannelKind::Text,
            name: "c".into(),
        };
        let guild = GuildInfo {
            id: 20,
            name: "g".into(),
            owner_id: PEER,
            channels: vec![channel(21)],
            members: vec![],
        };
        let (stub, dir) = (Stub::start().await, Tmp::new("guild"));
        let (ann, store) = signed_in(&stub, &dir).await;
        let me = main(&ann, |m| m.account.id);
        stub.facts().messages.insert(1, message_in(21, 1));
        let joined = WsServerBody::GuildJoined { guild };
        stub.send(joined.clone());
        eventually("the guild", || held_in(&store, 21) == [1]).await;
        assert!(!main(&ann, |m| m.unread.contains(&21)), "all before us");

        stub.facts().messages.insert(2, message_in(22, 2));
        stub.send(WsServerBody::ChannelCreated {
            guild_id: 20,
            channel: channel(22),
        });
        eventually("the channel", || held_in(&store, 22) == [2]).await;
        assert!(main(&ann, |m| m.unread.contains(&22)));

        // Out of the guild and back in: what was said meanwhile is fetched.
        stub.send(WsServerBody::MemberLeft {
            guild_id: 20,
            account_id: me,
        });
        stub.facts().messages.insert(3, message_in(21, 3));
        stub.send(joined);
        eventually("the rest", || held_in(&store, 21) == [1, 3]).await;
        assert!(main(&ann, |m| m.unread.contains(&21)));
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
