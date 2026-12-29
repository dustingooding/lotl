//! Announcements that publish or withdraw a prekey bundle
//!
//! An announcement is a kind 30078 event signed by its author's Nostr key. Relays keep only the
//! latest one from each author, so an empty announcement withdraws the bundle before it.

use crate::error::{LotlError, Result};
use crate::integrations::nostr::{
    relay::normalize_url,
    savepoint::Savepoint,
    session::{unix_time, VerifiedBundle},
    storage::{self, AnnouncedKeys, AnnouncementRecord, OwnAnnouncement},
    types::{
        NostrAnnouncement, NostrBundleAnnouncement, NostrBundleInfo, NostrBundleState, NostrConfig,
        NostrPublishedBundle, NostrVersionRequirement,
    },
};
use crate::Lotl;
use base64::{engine::general_purpose::STANDARD, Engine};
use nostr::{Event, EventBuilder, JsonUtil, Keys, Kind, Tag, Timestamp};
use semver::Version;
use std::{cmp::Ordering, fmt::Display, time::Duration};

const BUNDLE_TAG_NAME: &str = "d";

/// How far ahead of the clock an announcement may be dated before relays are likely to refuse it
const MAX_FUTURE: Duration = Duration::from_secs(10 * 60);

impl Lotl {
    /// Generates a prekey bundle and the event that publishes it
    ///
    /// Every relay needs the new event. To publish an existing one to another relay, use
    /// [`nostr_announcement_for_relay`](Self::nostr_announcement_for_relay) instead.
    ///
    /// # Arguments
    /// * `app_tags` - Tags to add to the event, such as the version of the app. Recipients that
    ///   require a version ignore bundles without that tag.
    ///
    /// # Errors
    /// Returns an error if a tag is empty or named `d`, which holds [`NostrConfig::bundle_tag`]
    pub async fn announce_nostr_bundle(
        &mut self,
        app_tags: &[Vec<String>],
        config: &NostrConfig,
    ) -> Result<NostrBundleAnnouncement> {
        let bundle = self.generate_nostr_bundle(config).await?;
        let content = STANDARD.encode(&bundle.bytes);
        let event_json = self.create_announcement(&content, app_tags, Some(&bundle), config)?;
        Ok(NostrBundleAnnouncement { event_json, bundle })
    }

    /// Tells whether the app should announce a bundle
    ///
    /// Call [`announce_nostr_bundle`](Self::announce_nostr_bundle) if the state is
    /// [`NeedsReplacing`](NostrBundleState::NeedsReplacing). Check this after key maintenance and
    /// after receiving messages. Unlike the results of those calls, the state stays the same until
    /// a new bundle is announced, also after a restart.
    pub fn nostr_bundle_state(&self, config: &NostrConfig) -> Result<NostrBundleState> {
        let author = self.derive_nostr_keypair(config)?.public_key.to_hex();
        Ok(match self.own_announcement(&author, config)? {
            Some(OwnAnnouncement { keys: AnnouncedKeys::None, .. }) => NostrBundleState::Withdrawn,
            Some(OwnAnnouncement { keys: AnnouncedKeys::Newest, event_json: Some(_), .. }) => {
                NostrBundleState::Current
            }
            Some(_) => NostrBundleState::NeedsReplacing,
            // 0.5 forgot the keys of a withdrawn bundle, but not that there was an announcement
            None if self.latest_announcement(&author, config)?.is_some() => {
                NostrBundleState::Withdrawn
            }
            None => NostrBundleState::NeverAnnounced,
        })
    }

    /// Returns our bundle or withdrawal if a relay still needs it
    ///
    /// Call this whenever a relay is connected, and after announcing or withdrawing a bundle. It
    /// returns the same signed event for every relay, until
    /// [`record_nostr_announcement_accepted`](Self::record_nostr_announcement_accepted) is called
    /// for that relay. The event is signed again only if a wrong clock dated it in the future and
    /// no relay accepted it.
    ///
    /// # Arguments
    /// * `relay` - The relay's URL. Different spellings of the same URL are recognized.
    ///
    /// # Returns
    /// Event JSON, or `None` if the relay has accepted it, if nothing was ever announced, or if
    /// the bundle [needs replacing](Self::nostr_bundle_state)
    pub fn nostr_announcement_for_relay(
        &self,
        relay: &str,
        config: &NostrConfig,
    ) -> Result<Option<String>> {
        let relay = normalize_url(relay)?;
        let keys = Keys::new(self.derive_nostr_keypair(config)?.secret_key);
        let Some(OwnAnnouncement { event_id, event_json: Some(event_json), keys: announced }) =
            self.own_announcement(&keys.public_key().to_hex(), config)?
        else {
            return Ok(None);
        };
        if announced == AnnouncedKeys::Outdated || self.has_relay_accepted(&relay, &event_id)? {
            return Ok(None);
        }
        self.correct_future_date(event_json, &keys, config).map(Some)
    }

    /// Records that a relay has accepted an event from
    /// [`announce_nostr_bundle`](Self::announce_nostr_bundle),
    /// [`withdraw_nostr_bundle`](Self::withdraw_nostr_bundle) or
    /// [`nostr_announcement_for_relay`](Self::nostr_announcement_for_relay)
    ///
    /// Does nothing if the event is unknown or was replaced by a newer one.
    pub fn record_nostr_announcement_accepted(&self, relay: &str, event_id: &str) -> Result<()> {
        let relay = normalize_url(relay)?;
        let conn = self.connection();
        let conn = conn.lock().unwrap();
        storage::record_announcement_accepted(&conn, &relay, event_id)
    }

    /// Creates the event that withdraws the published bundle, so that nobody opens new sessions
    ///
    /// Every relay that may hold the bundle needs it, see
    /// [`nostr_announcement_for_relay`](Self::nostr_announcement_for_relay). The bundle stays
    /// withdrawn until the app announces a new one.
    ///
    /// # Errors
    /// Returns an error for the same tags as [`announce_nostr_bundle`](Self::announce_nostr_bundle)
    pub fn withdraw_nostr_bundle(
        &self,
        app_tags: &[Vec<String>],
        config: &NostrConfig,
    ) -> Result<String> {
        self.create_announcement("", app_tags, None, config)
    }

    /// Checks an announcement received from a relay
    ///
    /// Remembers the latest announcement from each author, so a relay cannot bring back an older
    /// one, even after a restart. The latest one itself may be read any number of times.
    ///
    /// Opens no session and adds no contact. To do so, pass the bundle to
    /// [`process_nostr_bundle`](Self::process_nostr_bundle).
    ///
    /// # Errors
    /// Returns an error if the event's signature is invalid, if its bundle is unusable or belongs
    /// to someone other than the event's author, or if the required version is malformed
    pub fn read_nostr_announcement(
        &self,
        event_json: &str,
        required_version: &NostrVersionRequirement,
        config: &NostrConfig,
    ) -> Result<NostrAnnouncement> {
        let minimum = Version::parse(&required_version.minimum)
            .map_err(|e| LotlError::InvalidConfig(format!("Invalid minimum version: {}", e)))?;
        let event = Event::from_json(event_json).map_err(invalid_announcement)?;
        if event.kind != Kind::ApplicationSpecificData
            || tag_value(&event, BUNDLE_TAG_NAME) != Some(&config.bundle_tag)
        {
            return Ok(NostrAnnouncement::NotLotl);
        }
        event.verify().map_err(invalid_announcement)?;
        if event.pubkey == self.derive_nostr_keypair(config)?.public_key {
            return Ok(NostrAnnouncement::Ours);
        }

        let record = AnnouncementRecord::from(&event);
        if self.is_announcement_outdated(&record, config)? {
            return Ok(NostrAnnouncement::Outdated);
        }

        let author = record.author.clone();
        let version = tag_value(&event, &required_version.tag);
        let announcement = if event.content.is_empty() {
            NostrAnnouncement::Withdrawn { author }
        } else if !version.is_some_and(|version| is_compatible(version, &minimum)) {
            NostrAnnouncement::Incompatible { author, version: version.map(str::to_string) }
        } else {
            NostrAnnouncement::Published(self.read_bundle(&event, config)?)
        };
        self.record_announcement(&record, config)?;
        Ok(announcement)
    }

    fn read_bundle(&self, event: &Event, config: &NostrConfig) -> Result<NostrPublishedBundle> {
        let bytes = STANDARD.decode(&event.content)?;
        let bundle = VerifiedBundle::decode(&bytes, config)?;
        if bundle.nostr_public_key != event.pubkey {
            return Err(invalid_announcement("the bundle belongs to someone else"));
        }
        Ok(NostrPublishedBundle {
            author: event.pubkey.to_hex(),
            fingerprint: self.fingerprint_of(&bundle.identity_key),
            event_id: event.id.to_hex(),
            bytes,
        })
    }

    /// Signs an announcement and remembers it as our latest one
    fn create_announcement(
        &self,
        content: &str,
        app_tags: &[Vec<String>],
        bundle: Option<&NostrBundleInfo>,
        config: &NostrConfig,
    ) -> Result<String> {
        let mut tags = vec![Tag::identifier(&config.bundle_tag)];
        for tag in app_tags {
            tags.push(parse_app_tag(tag)?);
        }
        let keys = Keys::new(self.derive_nostr_keypair(config)?.secret_key);
        let event = self.sign_announcement(content, tags, &keys, config)?;
        let record = AnnouncementRecord::from(&event);
        let event_json = event.as_json();

        let savepoint = Savepoint::begin(self.connection())?;
        self.record_announcement(&record, config)?;
        {
            let conn = self.connection();
            let conn = conn.lock().unwrap();
            let bundle_tag = &config.bundle_tag;
            storage::store_own_announcement(&conn, bundle_tag, &record, &event_json, bundle)?;
        }
        savepoint.commit()?;
        Ok(event_json)
    }

    /// Relays refuse events from the future. If the clock ran ahead when our announcement was
    /// created, and no relay accepted it, this replaces it by one that says the same.
    fn correct_future_date(
        &self,
        event_json: String,
        keys: &Keys,
        config: &NostrConfig,
    ) -> Result<String> {
        let event = Event::from_json(&event_json).map_err(invalid_announcement)?;
        let accepted = self.accepted_announcement_time(keys, config)?;
        if !is_far_ahead(event.created_at.as_u64())? || is_any_far_ahead(accepted)? {
            return Ok(event_json);
        }

        let corrected = self.sign_announcement(&event.content, event.tags, keys, config)?;
        let event_json = corrected.as_json();
        let savepoint = Savepoint::begin(self.connection())?;
        self.record_announcement(&AnnouncementRecord::from(&corrected), config)?;
        {
            let conn = self.connection();
            let conn = conn.lock().unwrap();
            let event_id = corrected.id.to_hex();
            storage::replace_own_event(&conn, &config.bundle_tag, &event_id, &event_json)?;
        }
        savepoint.commit()?;
        Ok(event_json)
    }

    fn sign_announcement(
        &self,
        content: &str,
        tags: Vec<Tag>,
        keys: &Keys,
        config: &NostrConfig,
    ) -> Result<Event> {
        EventBuilder::new(Kind::ApplicationSpecificData, content, tags)
            .custom_created_at(self.next_announcement_time(keys, config)?)
            .to_event(keys)
            .map_err(|e| LotlError::Crypto(format!("Failed to sign announcement: {}", e)))
    }

    /// Relays drop an announcement that is not newer than the last, for example one that was
    /// created in the same second.
    ///
    /// If the clock once ran far ahead, relays probably refused what was created then. Dating
    /// later announcements after it would make relays refuse them too, so it counts only if a
    /// relay is known to accept such dates.
    fn next_announcement_time(&self, keys: &Keys, config: &NostrConfig) -> Result<Timestamp> {
        let author = keys.public_key().to_hex();
        let last = self.latest_announcement(&author, config)?.map(|last| last.created_at);
        let accepted = self.accepted_announcement_time(keys, config)?;

        let is_last_ignored = is_any_far_ahead(last)? && !is_any_far_ahead(accepted)?;
        let previous = if is_last_ignored { accepted } else { last };
        let now = unix_time()?.as_secs();
        Ok(previous.map_or(now, |previous| now.max(previous + 1)).into())
    }

    fn accepted_announcement_time(&self, keys: &Keys, config: &NostrConfig) -> Result<Option<u64>> {
        let author = keys.public_key().to_hex();
        let conn = self.connection();
        let conn = conn.lock().unwrap();
        storage::get_accepted_announcement_time(&conn, &config.bundle_tag, &author)
    }

    fn own_announcement(
        &self,
        author: &str,
        config: &NostrConfig,
    ) -> Result<Option<OwnAnnouncement>> {
        let conn = self.connection();
        let conn = conn.lock().unwrap();
        storage::get_own_announcement(&conn, &config.bundle_tag, author)
    }

    fn has_relay_accepted(&self, relay: &str, event_id: &str) -> Result<bool> {
        let conn = self.connection();
        let conn = conn.lock().unwrap();
        storage::has_relay_accepted(&conn, relay, event_id)
    }

    fn is_announcement_outdated(
        &self,
        announcement: &AnnouncementRecord,
        config: &NostrConfig,
    ) -> Result<bool> {
        let latest = self.latest_announcement(&announcement.author, config)?;
        Ok(latest.is_some_and(|latest| latest.replaces(announcement)))
    }

    fn latest_announcement(
        &self,
        author: &str,
        config: &NostrConfig,
    ) -> Result<Option<AnnouncementRecord>> {
        let conn = self.connection();
        let conn = conn.lock().unwrap();
        storage::get_latest_announcement(&conn, &config.bundle_tag, author)
    }

    fn record_announcement(
        &self,
        announcement: &AnnouncementRecord,
        config: &NostrConfig,
    ) -> Result<()> {
        let conn = self.connection();
        let conn = conn.lock().unwrap();
        storage::record_announcement(&conn, &config.bundle_tag, announcement)
    }
}

impl From<&Event> for AnnouncementRecord {
    fn from(event: &Event) -> Self {
        Self {
            author: event.pubkey.to_hex(),
            event_id: event.id.to_hex(),
            created_at: event.created_at.as_u64(),
        }
    }
}

impl AnnouncementRecord {
    /// Whether relays keep this announcement instead of the other one, according to NIP-01
    fn replaces(&self, other: &Self) -> bool {
        match self.created_at.cmp(&other.created_at) {
            Ordering::Greater => true,
            Ordering::Equal => self.event_id < other.event_id,
            Ordering::Less => false,
        }
    }
}

fn is_far_ahead(time: u64) -> Result<bool> {
    Ok(time > unix_time()?.as_secs() + MAX_FUTURE.as_secs())
}

fn is_any_far_ahead(time: Option<u64>) -> Result<bool> {
    time.map_or(Ok(false), is_far_ahead)
}

fn parse_app_tag(tag: &[String]) -> Result<Tag> {
    if tag.first().is_some_and(|name| name == BUNDLE_TAG_NAME) {
        return Err(LotlError::InvalidConfig("The app cannot set the d tag".to_string()));
    }
    Tag::parse(tag).map_err(|e| LotlError::InvalidConfig(format!("Invalid Nostr tag: {}", e)))
}

fn tag_value<'a>(event: &'a Event, name: &str) -> Option<&'a str> {
    event.tags.iter().find_map(|tag| match tag.as_slice() {
        [tag_name, value, ..] if tag_name == name => Some(value.as_str()),
        _ => None,
    })
}

fn is_compatible(version: &str, minimum: &Version) -> bool {
    Version::parse(version).is_ok_and(|version| version.cmp_precedence(minimum).is_ge())
}

fn invalid_announcement(reason: impl Display) -> LotlError {
    LotlError::Crypto(format!("Invalid bundle announcement: {}", reason))
}
