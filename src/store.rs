//! redb-backed storage. Values are JSON; table names carry a format version.

use std::fmt;
use std::path::Path;
use std::sync::Arc;

use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::model::{Bow, GarminStatus, Id, NotSentReason, Session, new_id};
use crate::vault::Sealed;

const USERS: TableDefinition<u128, &[u8]> = TableDefinition::new("users_v1");
const CREDENTIALS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("credentials_v1");
const USER_CREDENTIALS: TableDefinition<(u128, &[u8]), ()> =
    TableDefinition::new("user_credentials_v1");
const BOWS: TableDefinition<(u128, u128), &[u8]> = TableDefinition::new("bows_v1");
const SESSIONS: TableDefinition<(u128, u128), &[u8]> = TableDefinition::new("sessions_v1");
const LOGINS: TableDefinition<[u8; 32], &[u8]> = TableDefinition::new("logins_v1");
const GARMIN: TableDefinition<u128, &[u8]> = TableDefinition::new("garmin_v1");
const GARMIN_WRAPS: TableDefinition<(u128, &[u8]), &[u8]> = TableDefinition::new("garmin_wraps_v1");
const CEREMONIES: TableDefinition<u128, &[u8]> = TableDefinition::new("ceremonies_v1");

#[derive(Debug)]
pub struct StoreError {
    msg: String,
    duplicate: bool,
}

impl StoreError {
    fn new(msg: impl Into<String>) -> Self {
        StoreError {
            msg: msg.into(),
            duplicate: false,
        }
    }

    fn duplicate_credential() -> Self {
        StoreError {
            msg: "credential id already registered".into(),
            duplicate: true,
        }
    }

    /// The credential id is already registered (to this or another user).
    pub fn is_duplicate(&self) -> bool {
        self.duplicate
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "store: {}", self.msg)
    }
}

impl std::error::Error for StoreError {}

macro_rules! store_err_from {
    ($($t:ty),*) => {$(
        impl From<$t> for StoreError {
            fn from(e: $t) -> Self { StoreError::new(e.to_string()) }
        }
    )*};
}
store_err_from!(
    redb::Error,
    redb::DatabaseError,
    redb::TransactionError,
    redb::TableError,
    redb::StorageError,
    redb::CommitError,
    serde_json::Error
);

pub type Result<T> = std::result::Result<T, StoreError>;

#[derive(Serialize, Deserialize)]
struct UserRec {
    created_unix: i64,
}

#[derive(Serialize, Deserialize)]
struct CredRec {
    user: Id,
    /// The serialized webauthn-rs `Passkey` (JSON text).
    passkey: String,
}

#[derive(Serialize, Deserialize)]
struct LoginRec {
    user: Id,
    expires_unix: i64,
}

#[derive(Serialize, Deserialize)]
struct CeremonyRec {
    state: String,
    expires_unix: i64,
}

fn to_json<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(v)?)
}

fn from_json<T: DeserializeOwned>(b: &[u8]) -> Result<T> {
    Ok(serde_json::from_slice(b)?)
}

fn utf8(b: &[u8]) -> Result<String> {
    String::from_utf8(b.to_vec()).map_err(|e| StoreError::new(e.to_string()))
}

/// Key range covering every `(user, *)` entry.
fn user_range(user: Id) -> std::ops::RangeInclusive<(u128, u128)> {
    (user, 0)..=(user, u128::MAX)
}

/// A user's encrypted Garmin connection.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct GarminRec {
    pub blob: Sealed,
    pub needs_reconnect: bool,
    pub connected_unix: i64,
}

#[derive(Clone)]
pub struct Store {
    db: Arc<Database>,
}

impl Store {
    pub fn open(path: &Path) -> Result<Store> {
        let db = Database::create(path)?;
        let tx = db.begin_write()?;
        tx.open_table(USERS)?;
        tx.open_table(CREDENTIALS)?;
        tx.open_table(USER_CREDENTIALS)?;
        tx.open_table(BOWS)?;
        tx.open_table(SESSIONS)?;
        tx.open_table(LOGINS)?;
        tx.open_table(CEREMONIES)?;
        tx.open_table(GARMIN)?;
        tx.open_table(GARMIN_WRAPS)?;
        tx.commit()?;
        Ok(Store { db: Arc::new(db) })
    }

    // ---- users ----

    pub fn create_user(&self, now: i64) -> Result<Id> {
        let id = new_id();
        self.create_user_with_id(id, now)?;
        Ok(id)
    }

    pub fn create_user_with_id(&self, id: Id, now: i64) -> Result<()> {
        let tx = self.db.begin_write()?;
        tx.open_table(USERS)?
            .insert(id, to_json(&UserRec { created_unix: now })?.as_slice())?;
        tx.commit()?;
        Ok(())
    }

    pub fn user_exists(&self, user: Id) -> Result<bool> {
        let tx = self.db.begin_read()?;
        Ok(tx.open_table(USERS)?.get(user)?.is_some())
    }

    pub fn user_count(&self) -> Result<usize> {
        let tx = self.db.begin_read()?;
        Ok(tx.open_table(USERS)?.len()? as usize)
    }

    /// Removes the user and everything that belongs to them.
    pub fn delete_user(&self, user: Id) -> Result<()> {
        let tx = self.db.begin_write()?;
        {
            tx.open_table(USERS)?.remove(user)?;
            let mut uc = tx.open_table(USER_CREDENTIALS)?;
            let mut creds = tx.open_table(CREDENTIALS)?;
            let ids: Vec<Vec<u8>> = uc
                .extract_if(.., |(u, _), _| u == user)?
                .map(|r| r.map(|(k, _)| k.value().1.to_vec()))
                .collect::<std::result::Result<_, _>>()?;
            for id in ids {
                creds.remove(id.as_slice())?;
            }
            tx.open_table(BOWS)?
                .extract_if(user_range(user), |_, _| true)?
                .for_each(drop);
            tx.open_table(SESSIONS)?
                .extract_if(user_range(user), |_, _| true)?
                .for_each(drop);
            tx.open_table(LOGINS)?.retain(|_, v| {
                from_json::<LoginRec>(v)
                    .map(|l| l.user != user)
                    .unwrap_or(false)
            })?;
            Self::remove_garmin(&tx, user)?;
        }
        tx.commit()?;
        Ok(())
    }

    // ---- credentials ----

    /// Registers a credential for `user`. A credential id is registered at most
    /// once: re-registering an existing id (for anyone) is refused, as
    /// webauthn-rs requires of its callers.
    pub fn add_credential(&self, user: Id, cred_id: &[u8], passkey_json: &[u8]) -> Result<()> {
        let tx = self.db.begin_write()?;
        Self::insert_credential(&tx, user, cred_id, passkey_json)?;
        tx.commit()?;
        Ok(())
    }

    /// Creates the user and its first credential atomically: on a duplicate
    /// credential id nothing is stored.
    pub fn create_user_with_credential(
        &self,
        id: Id,
        now: i64,
        cred_id: &[u8],
        passkey_json: &[u8],
    ) -> Result<()> {
        let tx = self.db.begin_write()?;
        Self::insert_credential(&tx, id, cred_id, passkey_json)?;
        tx.open_table(USERS)?
            .insert(id, to_json(&UserRec { created_unix: now })?.as_slice())?;
        tx.commit()?;
        Ok(())
    }

    fn insert_credential(
        tx: &redb::WriteTransaction,
        user: Id,
        cred_id: &[u8],
        passkey_json: &[u8],
    ) -> Result<()> {
        let rec = to_json(&CredRec {
            user,
            passkey: utf8(passkey_json)?,
        })?;
        let mut creds = tx.open_table(CREDENTIALS)?;
        if creds.get(cred_id)?.is_some() {
            return Err(StoreError::duplicate_credential());
        }
        creds.insert(cred_id, rec.as_slice())?;
        tx.open_table(USER_CREDENTIALS)?
            .insert((user, cred_id), ())?;
        Ok(())
    }

    pub fn credential(&self, cred_id: &[u8]) -> Result<Option<(Id, Vec<u8>)>> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(CREDENTIALS)?;
        match t.get(cred_id)? {
            None => Ok(None),
            Some(v) => {
                let r: CredRec = from_json(v.value())?;
                Ok(Some((r.user, r.passkey.into_bytes())))
            }
        }
    }

    pub fn update_credential(&self, cred_id: &[u8], passkey_json: &[u8]) -> Result<()> {
        let tx = self.db.begin_write()?;
        {
            let mut t = tx.open_table(CREDENTIALS)?;
            let user = match t.get(cred_id)? {
                Some(v) => from_json::<CredRec>(v.value())?.user,
                None => return Err(StoreError::new("unknown credential")),
            };
            let rec = to_json(&CredRec {
                user,
                passkey: utf8(passkey_json)?,
            })?;
            t.insert(cred_id, rec.as_slice())?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn credential_ids(&self, user: Id) -> Result<Vec<Vec<u8>>> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(USER_CREDENTIALS)?;
        let mut out = Vec::new();
        for r in t.iter()? {
            let (k, _) = r?;
            let (u, id) = k.value();
            if u == user {
                out.push(id.to_vec());
            }
        }
        Ok(out)
    }

    // ---- bows ----

    pub fn put_bow(&self, user: Id, bow: &Bow) -> Result<()> {
        self.put(BOWS, user, bow.id, bow)
    }

    pub fn bow(&self, user: Id, id: Id) -> Result<Option<Bow>> {
        self.get(BOWS, user, id)
    }

    /// Sorted by name.
    pub fn bows(&self, user: Id) -> Result<Vec<Bow>> {
        let mut v: Vec<Bow> = self.list(BOWS, user)?;
        v.sort_by(|a, b| {
            a.name
                .to_lowercase()
                .cmp(&b.name.to_lowercase())
                .then(a.id.cmp(&b.id))
        });
        Ok(v)
    }

    pub fn delete_bow(&self, user: Id, id: Id) -> Result<bool> {
        self.delete(BOWS, user, id)
    }

    // ---- sessions ----

    pub fn put_session(&self, user: Id, s: &Session) -> Result<()> {
        self.put(SESSIONS, user, s.id, s)
    }

    /// Stores a new session and, if its bow still exists, remembers the end
    /// size on it — in one transaction, touching only `last_end_size`, so a
    /// concurrent edit or delete of the bow is never undone.
    pub fn add_session(&self, user: Id, s: &Session, end_size: u32) -> Result<()> {
        let tx = self.db.begin_write()?;
        {
            tx.open_table(SESSIONS)?
                .insert((user, s.id), to_json(s)?.as_slice())?;
            let mut bows = tx.open_table(BOWS)?;
            let existing: Option<Bow> = match bows.get((user, s.bow_id))? {
                Some(v) => Some(from_json(v.value())?),
                None => None,
            };
            if let Some(mut bow) = existing {
                bow.last_end_size = end_size;
                bows.insert((user, s.bow_id), to_json(&bow)?.as_slice())?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn session(&self, user: Id, id: Id) -> Result<Option<Session>> {
        self.get(SESSIONS, user, id)
    }

    /// Newest start first.
    pub fn sessions(&self, user: Id) -> Result<Vec<Session>> {
        let mut v: Vec<Session> = self.list(SESSIONS, user)?;
        v.sort_by(|a, b| {
            b.start_unix
                .cmp(&a.start_unix)
                .then(b.created_unix.cmp(&a.created_unix))
        });
        Ok(v)
    }

    pub fn delete_session(&self, user: Id, id: Id) -> Result<bool> {
        self.delete(SESSIONS, user, id)
    }

    // ---- logins ----

    pub fn put_login(&self, token_hash: [u8; 32], user: Id, expires_unix: i64) -> Result<()> {
        let tx = self.db.begin_write()?;
        tx.open_table(LOGINS)?.insert(
            token_hash,
            to_json(&LoginRec { user, expires_unix })?.as_slice(),
        )?;
        tx.commit()?;
        Ok(())
    }

    /// The logged-in user, or None when unknown or expired.
    pub fn login(&self, token_hash: [u8; 32], now: i64) -> Result<Option<Id>> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(LOGINS)?;
        Ok(match t.get(token_hash)? {
            Some(v) => {
                let l: LoginRec = from_json(v.value())?;
                (now < l.expires_unix).then_some(l.user)
            }
            None => None,
        })
    }

    pub fn delete_login(&self, token_hash: [u8; 32]) -> Result<()> {
        let tx = self.db.begin_write()?;
        tx.open_table(LOGINS)?.remove(token_hash)?;
        tx.commit()?;
        Ok(())
    }

    // ---- ceremonies ----

    pub fn put_ceremony(&self, id: Id, state_json: &[u8], expires_unix: i64) -> Result<()> {
        self.put_ceremony_at(id, state_json, expires_unix, i64::MIN)
    }

    /// Stores a ceremony and, in the same transaction, drops every ceremony
    /// that expired by `now`, so unauthenticated sign-in attempts can't pile
    /// up between gc runs.
    pub fn put_ceremony_at(
        &self,
        id: Id,
        state_json: &[u8],
        expires_unix: i64,
        now: i64,
    ) -> Result<()> {
        let rec = to_json(&CeremonyRec {
            state: utf8(state_json)?,
            expires_unix,
        })?;
        let tx = self.db.begin_write()?;
        {
            let mut t = tx.open_table(CEREMONIES)?;
            t.extract_if(.., |_, v| {
                from_json::<CeremonyRec>(v)
                    .map(|c| c.expires_unix <= now)
                    .unwrap_or(true)
            })?
            .for_each(drop);
            t.insert(id, rec.as_slice())?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Removes the ceremony; returns its state unless expired.
    pub fn take_ceremony(&self, id: Id, now: i64) -> Result<Option<Vec<u8>>> {
        let tx = self.db.begin_write()?;
        let out = {
            let mut t = tx.open_table(CEREMONIES)?;
            match t.remove(id)? {
                Some(v) => {
                    let c: CeremonyRec = from_json(v.value())?;
                    (now < c.expires_unix).then(|| c.state.into_bytes())
                }
                None => None,
            }
        };
        tx.commit()?;
        Ok(out)
    }

    /// Removes expired logins and ceremonies; returns how many.
    pub fn gc(&self, now: i64) -> Result<usize> {
        let tx = self.db.begin_write()?;
        let n = {
            let a = tx
                .open_table(LOGINS)?
                .extract_if(.., |_, v| {
                    from_json::<LoginRec>(v)
                        .map(|l| l.expires_unix <= now)
                        .unwrap_or(true)
                })?
                .count();
            let b = tx
                .open_table(CEREMONIES)?
                .extract_if(.., |_, v| {
                    from_json::<CeremonyRec>(v)
                        .map(|c| c.expires_unix <= now)
                        .unwrap_or(true)
                })?
                .count();
            a + b
        };
        tx.commit()?;
        Ok(n)
    }

    // ---- garmin ----

    /// Replaces the user's Garmin record and all its key wraps atomically.
    pub fn put_garmin(&self, user: Id, rec: &GarminRec, wraps: &[(Vec<u8>, Sealed)]) -> Result<()> {
        let tx = self.db.begin_write()?;
        Self::remove_garmin(&tx, user)?;
        tx.open_table(GARMIN)?
            .insert(user, to_json(rec)?.as_slice())?;
        let mut t = tx.open_table(GARMIN_WRAPS)?;
        for (cred, w) in wraps {
            t.insert((user, cred.as_slice()), to_json(w)?.as_slice())?;
        }
        drop(t);
        tx.commit()?;
        Ok(())
    }

    pub fn garmin(&self, user: Id) -> Result<Option<GarminRec>> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(GARMIN)?;
        match t.get(user)? {
            Some(v) => Ok(Some(from_json(v.value())?)),
            None => Ok(None),
        }
    }

    pub fn garmin_wrap(&self, user: Id, cred_id: &[u8]) -> Result<Option<Sealed>> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(GARMIN_WRAPS)?;
        match t.get((user, cred_id))? {
            Some(v) => Ok(Some(from_json(v.value())?)),
            None => Ok(None),
        }
    }

    pub fn garmin_wrapped_credentials(&self, user: Id) -> Result<Vec<Vec<u8>>> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(GARMIN_WRAPS)?;
        let mut out = Vec::new();
        for r in t.range((user, &[][..])..)? {
            let (k, _) = r?;
            let (u, c) = k.value();
            if u != user {
                break;
            }
            out.push(c.to_vec());
        }
        Ok(out)
    }

    /// Replaces the sealed credentials if the stored blob is still
    /// `expected` (its random nonce makes it a version token); false if the
    /// record is gone or was replaced (a reconnect) in the meantime.
    pub fn update_garmin_blob(&self, user: Id, expected: &Sealed, blob: &Sealed) -> Result<bool> {
        self.modify_garmin(user, expected, |r| r.blob = blob.clone())
    }

    /// Flags the connection as needing a re-login if its blob is still
    /// `expected`; false if the record is gone or was replaced.
    pub fn set_garmin_needs_reconnect(&self, user: Id, expected: &Sealed) -> Result<bool> {
        self.modify_garmin(user, expected, |r| r.needs_reconnect = true)
    }

    pub fn delete_garmin(&self, user: Id) -> Result<()> {
        let tx = self.db.begin_write()?;
        Self::remove_garmin(&tx, user)?;
        tx.commit()?;
        Ok(())
    }

    /// Compare-and-set on the user's record: applies `f` only if the stored
    /// blob equals `expected`.
    fn modify_garmin(
        &self,
        user: Id,
        expected: &Sealed,
        f: impl FnOnce(&mut GarminRec),
    ) -> Result<bool> {
        let tx = self.db.begin_write()?;
        let found = {
            let mut t = tx.open_table(GARMIN)?;
            let rec = t.get(user)?.map(|v| from_json::<GarminRec>(v.value()));
            match rec {
                Some(r) => {
                    let mut r = r?;
                    if r.blob == *expected {
                        f(&mut r);
                        t.insert(user, to_json(&r)?.as_slice())?;
                        true
                    } else {
                        false
                    }
                }
                None => false,
            }
        };
        tx.commit()?;
        Ok(found)
    }

    fn remove_garmin(tx: &redb::WriteTransaction, user: Id) -> Result<()> {
        tx.open_table(GARMIN)?.remove(user)?;
        tx.open_table(GARMIN_WRAPS)?
            .extract_if(.., |(u, _), _| u == user)?
            .for_each(drop);
        Ok(())
    }

    /// Changes one session in a single write transaction, so concurrent
    /// writers of other fields are never undone; false if the session is gone.
    fn modify_session(&self, user: Id, session: Id, f: impl FnOnce(&mut Session)) -> Result<bool> {
        let tx = self.db.begin_write()?;
        let found = {
            let mut t = tx.open_table(SESSIONS)?;
            let cur = t
                .get((user, session))?
                .map(|v| from_json::<Session>(v.value()));
            match cur {
                Some(s) => {
                    let mut s = s?;
                    f(&mut s);
                    t.insert((user, session), to_json(&s)?.as_slice())?;
                    true
                }
                None => false,
            }
        };
        tx.commit()?;
        Ok(found)
    }

    /// Sets a session's Garmin status; false if the session is gone. A first
    /// `Sent` also marks the session as exported.
    pub fn set_session_garmin(&self, user: Id, session: Id, st: &GarminStatus) -> Result<bool> {
        self.modify_session(user, session, |s| {
            if let GarminStatus::Sent { at_unix, .. } = st
                && s.exported_unix.is_none()
            {
                s.exported_unix = Some(*at_unix);
            }
            s.garmin = Some(st.clone());
        })
    }

    /// Marks a session exported at `now` unless it already is (the first
    /// time is kept); touches nothing else. False if the session is gone.
    pub fn mark_exported(&self, user: Id, session: Id, now: i64) -> Result<bool> {
        self.modify_session(user, session, |s| {
            s.exported_unix.get_or_insert(now);
        })
    }

    /// Marks a session not exported; touches nothing else. False if gone.
    pub fn clear_exported(&self, user: Id, session: Id) -> Result<bool> {
        self.modify_session(user, session, |s| s.exported_unix = None)
    }

    /// Disconnect sweep: in one transaction, the user's sessions still
    /// `Sending` become `NotSent{Interrupted}`; a status written by the
    /// worker in the meantime is kept. Returns how many.
    pub fn interrupt_user_uploads(&self, user: Id) -> Result<usize> {
        let tx = self.db.begin_write()?;
        let n = {
            let mut t = tx.open_table(SESSIONS)?;
            let mut stuck = Vec::new();
            for r in t.range(user_range(user))? {
                let (k, v) = r?;
                let s: Session = from_json(v.value())?;
                if matches!(s.garmin, Some(GarminStatus::Sending { .. })) {
                    stuck.push((k.value(), s));
                }
            }
            for (k, mut s) in stuck.iter().cloned() {
                s.garmin = Some(GarminStatus::NotSent {
                    reason: NotSentReason::Interrupted,
                });
                t.insert(k, to_json(&s)?.as_slice())?;
            }
            stuck.len()
        };
        tx.commit()?;
        Ok(n)
    }

    /// Startup sweep: uploads that were in flight when the process died.
    pub fn mark_interrupted_uploads(&self) -> Result<usize> {
        let tx = self.db.begin_write()?;
        let n = {
            let mut t = tx.open_table(SESSIONS)?;
            let mut stuck = Vec::new();
            for r in t.iter()? {
                let (k, v) = r?;
                let s: Session = from_json(v.value())?;
                if matches!(s.garmin, Some(GarminStatus::Sending { .. })) {
                    stuck.push((k.value(), s));
                }
            }
            for (k, mut s) in stuck.iter().cloned() {
                s.garmin = Some(GarminStatus::NotSent {
                    reason: NotSentReason::Interrupted,
                });
                t.insert(k, to_json(&s)?.as_slice())?;
            }
            stuck.len()
        };
        tx.commit()?;
        Ok(n)
    }

    // ---- helpers for (user, id) tables ----

    fn put<T: Serialize>(
        &self,
        def: TableDefinition<(u128, u128), &[u8]>,
        user: Id,
        id: Id,
        v: &T,
    ) -> Result<()> {
        let tx = self.db.begin_write()?;
        tx.open_table(def)?
            .insert((user, id), to_json(v)?.as_slice())?;
        tx.commit()?;
        Ok(())
    }

    fn get<T: DeserializeOwned>(
        &self,
        def: TableDefinition<(u128, u128), &[u8]>,
        user: Id,
        id: Id,
    ) -> Result<Option<T>> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(def)?;
        match t.get((user, id))? {
            Some(v) => Ok(Some(from_json(v.value())?)),
            None => Ok(None),
        }
    }

    fn list<T: DeserializeOwned>(
        &self,
        def: TableDefinition<(u128, u128), &[u8]>,
        user: Id,
    ) -> Result<Vec<T>> {
        let tx = self.db.begin_read()?;
        let t = tx.open_table(def)?;
        let mut out = Vec::new();
        for r in t.range(user_range(user))? {
            let (_, v) = r?;
            out.push(from_json(v.value())?);
        }
        Ok(out)
    }

    fn delete(&self, def: TableDefinition<(u128, u128), &[u8]>, user: Id, id: Id) -> Result<bool> {
        let tx = self.db.begin_write()?;
        let existed = tx.open_table(def)?.remove((user, id))?.is_some();
        tx.commit()?;
        Ok(existed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calc::{BowParams, BowType, compute};
    use crate::model::{Bow, GarminStatus, NotSentReason, Session, new_id};

    fn store() -> (Store, tempfile::NamedTempFile) {
        let f = tempfile::NamedTempFile::new().unwrap();
        (Store::open(f.path()).unwrap(), f)
    }

    fn params() -> BowParams {
        BowParams {
            bow_type: BowType::Recurve,
            peak_lb: 40.0,
            holding_lb: 40.0,
            draw_length_in: 28.0,
            rig_kg: 0.0,
            hold_s: 15.0,
        }
    }

    fn bow(name: &str) -> Bow {
        Bow {
            id: new_id(),
            name: name.into(),
            params: params(),
            last_end_size: 6,
        }
    }

    fn session(bow: &Bow, start: i64) -> Session {
        Session {
            id: new_id(),
            bow_id: bow.id,
            bow_name: bow.name.clone(),
            params: bow.params.clone(),
            start_unix: start,
            utc_offset_min: 60,
            duration_s: 3600,
            end_size: 6,
            shots: 60,
            result: compute(&bow.params, 60),
            created_unix: start,
            exported_unix: None,
            garmin: None,
        }
    }

    #[test]
    fn bows_roundtrip_and_sorted_by_name() {
        let (s, _f) = store();
        let u = s.create_user(0).unwrap();
        let (b, a) = (bow("b"), bow("a"));
        s.put_bow(u, &b).unwrap();
        s.put_bow(u, &a).unwrap();
        assert_eq!(s.bow(u, b.id).unwrap(), Some(b.clone()));
        assert_eq!(s.bows(u).unwrap(), vec![a, b]);
    }

    #[test]
    fn sessions_newest_first() {
        let (s, _f) = store();
        let u = s.create_user(0).unwrap();
        let b = bow("x");
        let (old, new) = (session(&b, 1_000_000_000), session(&b, 1_700_000_000));
        s.put_session(u, &old).unwrap();
        s.put_session(u, &new).unwrap();
        assert_eq!(s.sessions(u).unwrap(), vec![new.clone(), old]);
        assert!(s.delete_session(u, new.id).unwrap());
        assert_eq!(s.session(u, new.id).unwrap(), None);
    }

    #[test]
    fn user_isolation() {
        let (s, _f) = store();
        let (a, b) = (s.create_user(0).unwrap(), s.create_user(0).unwrap());
        let bw = bow("a's");
        s.put_bow(a, &bw).unwrap();
        let ss = session(&bw, 1_700_000_000);
        s.put_session(a, &ss).unwrap();
        assert_eq!(s.bow(b, bw.id).unwrap(), None);
        assert!(!s.delete_bow(b, bw.id).unwrap());
        assert!(s.bows(b).unwrap().is_empty());
        assert_eq!(s.session(b, ss.id).unwrap(), None);
        assert!(!s.delete_session(b, ss.id).unwrap());
        assert_eq!(s.bow(a, bw.id).unwrap(), Some(bw));
        assert_eq!(s.sessions(a).unwrap().len(), 1);
    }

    #[test]
    fn delete_user_cascades() {
        let (s, _f) = store();
        let (a, b) = (s.create_user(0).unwrap(), s.create_user(0).unwrap());
        for u in [a, b] {
            let bw = bow("x");
            s.put_bow(u, &bw).unwrap();
            s.put_session(u, &session(&bw, 1_700_000_000)).unwrap();
            s.add_credential(u, &u.to_le_bytes(), b"{}").unwrap();
            s.put_login([u as u8; 32], u, i64::MAX).unwrap();
            s.put_garmin(u, &grec(1), &[(u.to_le_bytes().to_vec(), sealed(2))])
                .unwrap();
        }
        s.delete_user(a).unwrap();
        assert!(!s.user_exists(a).unwrap());
        assert!(s.bows(a).unwrap().is_empty());
        assert!(s.sessions(a).unwrap().is_empty());
        assert!(s.credential_ids(a).unwrap().is_empty());
        assert_eq!(s.credential(&a.to_le_bytes()).unwrap(), None);
        assert_eq!(s.login([a as u8; 32], 0).unwrap(), None);
        assert_eq!(s.garmin(a).unwrap(), None);
        assert_eq!(s.garmin_wrap(a, &a.to_le_bytes()).unwrap(), None);
        assert!(s.user_exists(b).unwrap());
        assert_eq!(s.bows(b).unwrap().len(), 1);
        assert_eq!(s.sessions(b).unwrap().len(), 1);
        assert_eq!(s.credential_ids(b).unwrap(), vec![b.to_le_bytes().to_vec()]);
        assert_eq!(s.login([b as u8; 32], 0).unwrap(), Some(b));
        assert_eq!(s.user_count().unwrap(), 1);
    }

    fn sealed(b: u8) -> crate::vault::Sealed {
        crate::vault::Sealed {
            nonce: [b; 12],
            ct: vec![b; 4],
        }
    }

    fn grec(b: u8) -> GarminRec {
        GarminRec {
            blob: sealed(b),
            needs_reconnect: false,
            connected_unix: 1_700_000_000,
        }
    }

    #[test]
    fn garmin_put_get_replace() {
        let (s, _f) = store();
        let u = s.create_user(0).unwrap();
        assert_eq!(s.garmin(u).unwrap(), None);
        s.put_garmin(
            u,
            &grec(1),
            &[(b"A".to_vec(), sealed(2)), (b"B".to_vec(), sealed(3))],
        )
        .unwrap();
        assert_eq!(s.garmin(u).unwrap(), Some(grec(1)));
        assert_eq!(s.garmin_wrap(u, b"A").unwrap(), Some(sealed(2)));
        s.put_garmin(u, &grec(4), &[(b"C".to_vec(), sealed(5))])
            .unwrap();
        assert_eq!(s.garmin(u).unwrap(), Some(grec(4)));
        assert_eq!(
            s.garmin_wrapped_credentials(u).unwrap(),
            vec![b"C".to_vec()]
        );
        assert_eq!(s.garmin_wrap(u, b"A").unwrap(), None);
        assert_eq!(s.garmin_wrap(u, b"C").unwrap(), Some(sealed(5)));
    }

    #[test]
    fn garmin_update_after_delete_is_noop() {
        let (s, _f) = store();
        let u = s.create_user(0).unwrap();
        s.put_garmin(u, &grec(1), &[(b"A".to_vec(), sealed(2))])
            .unwrap();
        assert!(s.update_garmin_blob(u, &sealed(1), &sealed(9)).unwrap());
        assert_eq!(s.garmin(u).unwrap().unwrap().blob, sealed(9));
        assert!(s.set_garmin_needs_reconnect(u, &sealed(9)).unwrap());
        assert!(s.garmin(u).unwrap().unwrap().needs_reconnect);
        s.delete_garmin(u).unwrap();
        assert!(!s.update_garmin_blob(u, &sealed(9), &sealed(7)).unwrap());
        assert!(!s.set_garmin_needs_reconnect(u, &sealed(9)).unwrap());
        assert_eq!(s.garmin(u).unwrap(), None);
        assert!(s.garmin_wrapped_credentials(u).unwrap().is_empty());
    }

    #[test]
    fn garmin_writes_refuse_a_replaced_record() {
        // A worker holding the old blob must not touch a newer connection.
        let (s, _f) = store();
        let u = s.create_user(0).unwrap();
        s.put_garmin(u, &grec(1), &[(b"A".to_vec(), sealed(2))])
            .unwrap();
        s.put_garmin(u, &grec(4), &[(b"B".to_vec(), sealed(5))])
            .unwrap();
        assert!(!s.update_garmin_blob(u, &sealed(1), &sealed(9)).unwrap());
        assert!(!s.set_garmin_needs_reconnect(u, &sealed(1)).unwrap());
        assert_eq!(s.garmin(u).unwrap(), Some(grec(4)));
    }

    #[test]
    fn mark_exported_keeps_first_time_and_garmin_status() {
        let (s, _f) = store();
        let u = s.create_user(0).unwrap();
        let ss = session(&bow("x"), 1_700_000_000);
        s.put_session(u, &ss).unwrap();
        let sent = GarminStatus::Sent {
            at_unix: 50,
            activity_id: Some("1".into()),
        };
        // Written by the worker after the handler read the session.
        s.set_session_garmin(u, ss.id, &GarminStatus::Sending { since_unix: 1 })
            .unwrap();
        assert!(s.mark_exported(u, ss.id, 100).unwrap());
        let got = s.session(u, ss.id).unwrap().unwrap();
        assert_eq!(got.exported_unix, Some(100));
        assert_eq!(got.garmin, Some(GarminStatus::Sending { since_unix: 1 }));
        s.set_session_garmin(u, ss.id, &sent).unwrap();
        assert!(s.mark_exported(u, ss.id, 200).unwrap());
        let got = s.session(u, ss.id).unwrap().unwrap();
        assert_eq!(got.exported_unix, Some(100));
        assert_eq!(got.garmin, Some(sent.clone()));
        assert!(s.clear_exported(u, ss.id).unwrap());
        let got = s.session(u, ss.id).unwrap().unwrap();
        assert_eq!(got.exported_unix, None);
        assert_eq!(got.garmin, Some(sent));
        assert!(!s.mark_exported(u, new_id(), 1).unwrap());
        assert!(!s.clear_exported(u, new_id()).unwrap());
    }

    #[test]
    fn interrupt_user_uploads_touches_only_that_users_sending() {
        let (s, _f) = store();
        let (u, other) = (s.create_user(0).unwrap(), s.create_user(0).unwrap());
        let b = bow("x");
        let mk = |user| {
            let ss = session(&b, 1_700_000_000);
            s.put_session(user, &ss).unwrap();
            ss.id
        };
        let (sending, sent_id, theirs) = (mk(u), mk(u), mk(other));
        let st = GarminStatus::Sending { since_unix: 5 };
        s.set_session_garmin(u, sending, &st).unwrap();
        s.set_session_garmin(other, theirs, &st).unwrap();
        let sent = GarminStatus::Sent {
            at_unix: 6,
            activity_id: None,
        };
        s.set_session_garmin(u, sent_id, &sent).unwrap();
        assert_eq!(s.interrupt_user_uploads(u).unwrap(), 1);
        let interrupted = Some(GarminStatus::NotSent {
            reason: NotSentReason::Interrupted,
        });
        assert_eq!(s.session(u, sending).unwrap().unwrap().garmin, interrupted);
        assert_eq!(s.session(u, sent_id).unwrap().unwrap().garmin, Some(sent));
        assert_eq!(s.session(other, theirs).unwrap().unwrap().garmin, Some(st));
    }

    #[test]
    fn garmin_deleted_with_user() {
        let (s, _f) = store();
        let (a, b) = (s.create_user(0).unwrap(), s.create_user(0).unwrap());
        for u in [a, b] {
            s.put_garmin(u, &grec(1), &[(b"A".to_vec(), sealed(2))])
                .unwrap();
        }
        s.delete_user(a).unwrap();
        assert_eq!(s.garmin(a).unwrap(), None);
        assert_eq!(s.garmin_wrap(a, b"A").unwrap(), None);
        assert_eq!(s.garmin(b).unwrap(), Some(grec(1)));
        assert_eq!(s.garmin_wrap(b, b"A").unwrap(), Some(sealed(2)));
    }

    #[test]
    fn set_session_garmin_sent_sets_exported_once() {
        let (s, _f) = store();
        let u = s.create_user(0).unwrap();
        let b = bow("x");
        let ss = session(&b, 1_700_000_000);
        s.put_session(u, &ss).unwrap();
        let sent = |at| GarminStatus::Sent {
            at_unix: at,
            activity_id: Some("42".into()),
        };
        assert!(s.set_session_garmin(u, ss.id, &sent(100)).unwrap());
        let got = s.session(u, ss.id).unwrap().unwrap();
        assert_eq!(got.exported_unix, Some(100));
        assert_eq!(got.garmin, Some(sent(100)));
        assert!(s.set_session_garmin(u, ss.id, &sent(200)).unwrap());
        let got = s.session(u, ss.id).unwrap().unwrap();
        assert_eq!(got.exported_unix, Some(100));
        assert_eq!(got.garmin, Some(sent(200)));
        assert!(!s.set_session_garmin(u, new_id(), &sent(1)).unwrap());
    }

    #[test]
    fn mark_interrupted_uploads() {
        let (s, _f) = store();
        let u = s.create_user(0).unwrap();
        let b = bow("x");
        let ids: Vec<_> = (0..3)
            .map(|i| {
                let ss = session(&b, 1_700_000_000 + i);
                s.put_session(u, &ss).unwrap();
                ss.id
            })
            .collect();
        let sending = GarminStatus::Sending { since_unix: 5 };
        s.set_session_garmin(u, ids[0], &sending).unwrap();
        s.set_session_garmin(u, ids[1], &sending).unwrap();
        let sent = GarminStatus::Sent {
            at_unix: 6,
            activity_id: None,
        };
        s.set_session_garmin(u, ids[2], &sent).unwrap();
        assert_eq!(s.mark_interrupted_uploads().unwrap(), 2);
        let interrupted = Some(GarminStatus::NotSent {
            reason: NotSentReason::Interrupted,
        });
        for id in &ids[..2] {
            assert_eq!(s.session(u, *id).unwrap().unwrap().garmin, interrupted);
        }
        assert_eq!(s.session(u, ids[2]).unwrap().unwrap().garmin, Some(sent));
        assert_eq!(s.mark_interrupted_uploads().unwrap(), 0);
    }

    #[test]
    fn old_session_json_decodes() {
        let b = bow("x");
        let json = serde_json::to_string(&session(&b, 1_700_000_000)).unwrap();
        let old = json.replace(",\"garmin\":null", "");
        assert!(!old.contains("garmin"));
        let got: Session = serde_json::from_str(&old).unwrap();
        assert_eq!(got.garmin, None);
    }

    #[test]
    fn credentials_roundtrip_and_update() {
        let (s, _f) = store();
        let u = s.create_user(0).unwrap();
        s.add_credential(u, b"cred", b"{\"v\":1}").unwrap();
        assert_eq!(
            s.credential(b"cred").unwrap(),
            Some((u, b"{\"v\":1}".to_vec()))
        );
        s.update_credential(b"cred", b"{\"v\":2}").unwrap();
        assert_eq!(
            s.credential(b"cred").unwrap(),
            Some((u, b"{\"v\":2}".to_vec()))
        );
    }

    #[test]
    fn credential_id_cannot_be_taken_over() {
        let (s, _f) = store();
        let a = s.create_user(0).unwrap();
        s.add_credential(a, b"cred", b"{\"a\":1}").unwrap();
        let b = s.create_user(0).unwrap();
        assert!(
            s.add_credential(b, b"cred", b"{\"b\":1}")
                .unwrap_err()
                .is_duplicate()
        );
        assert_eq!(
            s.credential(b"cred").unwrap(),
            Some((a, b"{\"a\":1}".to_vec()))
        );
        assert!(s.credential_ids(b).unwrap().is_empty());
    }

    #[test]
    fn registration_with_taken_credential_creates_no_user() {
        let (s, _f) = store();
        let a = s.create_user(0).unwrap();
        s.add_credential(a, b"cred", b"{}").unwrap();
        let err = s
            .create_user_with_credential(99, 0, b"cred", b"{}")
            .unwrap_err();
        assert!(err.is_duplicate());
        assert!(!s.user_exists(99).unwrap());
        assert_eq!(s.user_count().unwrap(), 1);
        s.create_user_with_credential(100, 0, b"other", b"{}")
            .unwrap();
        assert_eq!(s.credential(b"other").unwrap(), Some((100, b"{}".to_vec())));
        assert_eq!(s.credential_ids(100).unwrap(), vec![b"other".to_vec()]);
    }

    #[test]
    fn saving_session_never_resurrects_deleted_bow() {
        let (s, _f) = store();
        let u = s.create_user(0).unwrap();
        let mut b = bow("x");
        s.put_bow(u, &b).unwrap();
        // Session saved while the bow still exists: end size is remembered.
        s.add_session(u, &session(&b, 1_700_000_000), 4).unwrap();
        assert_eq!(s.bow(u, b.id).unwrap().unwrap().last_end_size, 4);
        // An edit made elsewhere is kept (only last_end_size changes).
        b.name = "renamed".into();
        s.put_bow(u, &b).unwrap();
        s.add_session(u, &session(&b, 1_700_000_100), 3).unwrap();
        let stored = s.bow(u, b.id).unwrap().unwrap();
        assert_eq!((stored.name.as_str(), stored.last_end_size), ("renamed", 3));
        // Deleted meanwhile: the session is stored, the bow stays deleted.
        s.delete_bow(u, b.id).unwrap();
        s.add_session(u, &session(&b, 1_700_000_200), 6).unwrap();
        assert_eq!(s.bow(u, b.id).unwrap(), None);
        assert_eq!(s.sessions(u).unwrap().len(), 3);
    }

    #[test]
    fn create_user_with_id_and_count() {
        let (s, _f) = store();
        assert_eq!(s.user_count().unwrap(), 0);
        s.create_user_with_id(42, 0).unwrap();
        assert!(s.user_exists(42).unwrap());
        assert_eq!(s.user_count().unwrap(), 1);
    }

    #[test]
    fn login_expires() {
        let (s, _f) = store();
        let u = s.create_user(0).unwrap();
        s.put_login([1; 32], u, 100).unwrap();
        assert_eq!(s.login([1; 32], 99).unwrap(), Some(u));
        assert_eq!(s.login([1; 32], 100).unwrap(), None);
        s.delete_login([1; 32]).unwrap();
        assert_eq!(s.login([1; 32], 0).unwrap(), None);
    }

    #[test]
    fn ceremony_is_single_use_and_expires() {
        let (s, _f) = store();
        s.put_ceremony(7, b"state", 100).unwrap();
        assert_eq!(s.take_ceremony(7, 50).unwrap(), Some(b"state".to_vec()));
        assert_eq!(s.take_ceremony(7, 50).unwrap(), None);
        s.put_ceremony(8, b"state", 100).unwrap();
        assert_eq!(s.take_ceremony(8, 100).unwrap(), None);
    }

    #[test]
    fn new_ceremony_purges_expired_ones() {
        let (s, _f) = store();
        s.put_ceremony(1, b"old", 100).unwrap();
        s.put_ceremony(2, b"live", 1_000).unwrap();
        s.put_ceremony_at(3, b"new", 1_000, 200).unwrap();
        // The expired one is gone even though nobody took it or ran gc.
        assert_eq!(s.gc(0).unwrap(), 0);
        assert_eq!(s.take_ceremony(1, 0).unwrap(), None);
        assert_eq!(s.take_ceremony(2, 200).unwrap(), Some(b"live".to_vec()));
        assert_eq!(s.take_ceremony(3, 200).unwrap(), Some(b"new".to_vec()));
    }

    #[test]
    fn gc_removes_only_expired() {
        let (s, _f) = store();
        let u = s.create_user(0).unwrap();
        s.put_login([1; 32], u, 100).unwrap();
        s.put_login([2; 32], u, 300).unwrap();
        s.put_ceremony(1, b"x", 100).unwrap();
        s.put_ceremony(2, b"x", 300).unwrap();
        assert_eq!(s.gc(200).unwrap(), 2);
        assert_eq!(s.login([2; 32], 200).unwrap(), Some(u));
        assert_eq!(s.take_ceremony(2, 200).unwrap(), Some(b"x".to_vec()));
    }

    #[test]
    fn reopen_keeps_data() {
        let f = tempfile::NamedTempFile::new().unwrap();
        let bw = bow("kept");
        let u = {
            let s = Store::open(f.path()).unwrap();
            let u = s.create_user(0).unwrap();
            s.put_bow(u, &bw).unwrap();
            u
        };
        let s = Store::open(f.path()).unwrap();
        assert_eq!(s.bow(u, bw.id).unwrap(), Some(bw));
    }
}
