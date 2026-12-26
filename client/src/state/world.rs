//! The cached world: what the last `Ready` and the events after it taught
//! us, kept in the local store so the app opens without its Instance.

use bysyc_common::protocol::{AccountBrief, AccountInfo, DmChannel, GuildInfo};
use serde::{Deserialize, Serialize};

use super::{ConnStatus, EngineBoot, MainState};

/// The part of [`MainState`] the Instance owns, plus the unread channels.
/// Presence, voice and mailbox are only meaningful live and are left out.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct World {
    account: AccountInfo,
    friends: Vec<AccountBrief>,
    incoming_requests: Vec<AccountBrief>,
    outgoing_requests: Vec<AccountBrief>,
    guilds: Vec<GuildInfo>,
    dms: Vec<DmChannel>,
    #[serde(default)]
    unread: Vec<i64>,
}

impl MainState {
    pub fn world(&self) -> World {
        let mut unread: Vec<i64> = self.unread.iter().copied().collect();
        unread.sort_unstable();
        World {
            account: self.account.clone(),
            friends: self.friends.clone(),
            incoming_requests: self.incoming_requests.clone(),
            outgoing_requests: self.outgoing_requests.clone(),
            guilds: self.guilds.clone(),
            dms: self.dms.clone(),
            unread,
        }
    }

    /// The world as of the last connection, shown as offline until the next
    /// `Ready` replaces it.
    pub fn from_world(world: World, boot: EngineBoot, status: String) -> MainState {
        let mut friends = world.friends;
        for f in &mut friends {
            f.online = false;
        }
        let mut m = MainState::from_ready(
            world.account,
            friends,
            world.incoming_requests,
            world.outgoing_requests,
            world.guilds,
            world.dms,
            Vec::new(),
            Some(boot),
        );
        m.unread = world.unread.into_iter().collect();
        m.connection = ConnStatus::Reconnecting(status);
        m.seed_world();
        m
    }
}
