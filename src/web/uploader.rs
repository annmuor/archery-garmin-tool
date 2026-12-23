//! Background Garmin uploads, retried with backoff. Each job runs as its own
//! tokio task, so one job's backoff never holds up another.
//!
//! The caller sets the session to `Sending` and hands over the unlocked DEK;
//! the job's task owns it for the life of the job (at most the retry window,
//! [`SENDING_STALE_AFTER`]) and drops it when the job ends. Retries live in
//! memory only and are never shown to the user.

use std::sync::Arc;
use std::time::Duration;

use zeroize::Zeroizing;

use crate::garmin::{GarminApi, GarminError, GarminTokens, UploadOutcome};
use crate::model::{GarminStatus, Id, NotSentReason, id_hex};
use crate::store::{Store, StoreError};
use crate::vault::{self, Dek, Sealed};

use super::now_unix;

/// Waits between attempts after a transient failure; one retry per entry.
pub const BACKOFF: [Duration; 4] = [
    Duration::from_secs(30),
    Duration::from_secs(2 * 60),
    Duration::from_secs(10 * 60),
    Duration::from_secs(30 * 60),
];

/// Slack on top of the backoff for the Garmin requests themselves.
const STALE_MARGIN: Duration = Duration::from_secs(10 * 60);

/// A session still `Sending` this long after it started can no longer be
/// in flight (the whole retry window plus a margin): it is shown as not sent
/// and may be sent again.
pub const SENDING_STALE_AFTER: Duration = {
    let mut secs = STALE_MARGIN.as_secs();
    let mut i = 0;
    while i < BACKOFF.len() {
        secs += BACKOFF[i].as_secs();
        i += 1;
    }
    Duration::from_secs(secs)
};

/// True if a `Sending` status that started at `since_unix` is older than
/// the retry window, i.e. the upload is certainly no longer running.
pub fn sending_is_stale(since_unix: i64, now: i64) -> bool {
    now.saturating_sub(since_unix) > SENDING_STALE_AFTER.as_secs() as i64
}

pub struct Job {
    pub user: Id,
    pub session: Id,
    pub dek: Dek,
}

#[derive(Clone)]
pub struct Uploader {
    store: Store,
    garmin: Arc<dyn GarminApi>,
    backoff: Arc<[Duration]>,
}

impl Uploader {
    /// An uploader; building it needs no tokio runtime.
    pub fn new(store: Store, garmin: Arc<dyn GarminApi>, backoff: Vec<Duration>) -> Uploader {
        Uploader {
            store,
            garmin,
            backoff: backoff.into(),
        }
    }

    /// Same as [`new`](Self::new); kept for callers that start it in a runtime.
    pub fn spawn(store: Store, garmin: Arc<dyn GarminApi>, backoff: Vec<Duration>) -> Uploader {
        Self::new(store, garmin, backoff)
    }

    /// Starts an upload as its own task. The caller has already set the
    /// session to `Sending`. Must be called inside a tokio runtime (any
    /// request handler is); otherwise the job (and its DEK) is dropped.
    pub fn enqueue(&self, job: Job) {
        let Ok(h) = tokio::runtime::Handle::try_current() else {
            tracing::error!("garmin upload: no tokio runtime, job dropped");
            return;
        };
        let (store, garmin, backoff) = (
            self.store.clone(),
            self.garmin.clone(),
            self.backoff.clone(),
        );
        let enqueued_unix = now_unix();
        let inner = h.spawn(async move {
            run_job(&store, &*garmin, &backoff, job, enqueued_unix).await;
        });
        // Watched by a second task only to log a panic.
        h.spawn(async move {
            if inner.await.is_err() {
                tracing::error!("garmin upload: job panicked");
            }
        });
    }
}

/// Startup sweep: sessions left `Sending` by a previous process become
/// `NotSent{Interrupted}`. Returns how many.
pub fn prepare_store(store: &Store) -> Result<usize, StoreError> {
    store.mark_interrupted_uploads()
}

/// How a job ends.
enum End {
    /// Write this status on the session.
    Status(GarminStatus),
    /// Write nothing: the session is gone.
    Drop,
}

fn not_sent(reason: NotSentReason) -> End {
    End::Status(GarminStatus::NotSent { reason })
}

/// The Garmin record this job started with is gone (disconnected,
/// reconnected, or the user was deleted). The session, if it still exists,
/// must not stay "Sending"; writing the status never recreates a deleted
/// session.
fn disconnected() -> End {
    not_sent(NotSentReason::Interrupted)
}

/// Runs one job to completion (all attempts). The DEK is dropped on return.
/// `enqueued_unix` is when the job was queued: a record connected at or
/// after it is a reconnect, not a key mismatch.
pub(crate) async fn run_job(
    store: &Store,
    garmin: &dyn GarminApi,
    backoff: &[Duration],
    job: Job,
    enqueued_unix: i64,
) {
    let Job { user, session, dek } = job;
    let end = match attempts(store, garmin, backoff, user, session, &dek, enqueued_unix).await {
        Ok(end) => end,
        Err(_) => {
            tracing::error!("garmin upload: store error");
            not_sent(NotSentReason::GaveUp)
        }
    };
    drop(dek);
    match end {
        End::Drop => tracing::info!("garmin upload: dropped (session deleted)"),
        End::Status(st) => {
            match &st {
                GarminStatus::Sent { .. } => tracing::info!("garmin upload: sent"),
                GarminStatus::NotSent { reason } => match reason {
                    NotSentReason::GaveUp => tracing::warn!("garmin upload: gave up"),
                    NotSentReason::NeedsReconnect => {
                        tracing::warn!("garmin upload: sign-in rejected, needs reconnect")
                    }
                    NotSentReason::PasskeyNotLinked => {
                        tracing::warn!("garmin upload: key does not open the stored sign-in")
                    }
                    NotSentReason::Interrupted => {
                        tracing::info!(
                            "garmin upload: stopped (disconnected, reconnected or deleted)"
                        )
                    }
                    NotSentReason::NoUnlock => {}
                },
                GarminStatus::Sending { .. } => {}
            }
            if store.set_session_garmin(user, session, &st).is_err() {
                tracing::error!("garmin upload: could not save status");
            }
        }
    }
}

async fn attempts(
    store: &Store,
    garmin: &dyn GarminApi,
    backoff: &[Duration],
    user: Id,
    session: Id,
    dek: &Dek,
    enqueued_unix: i64,
) -> Result<End, StoreError> {
    let mut waits = backoff.iter();
    let mut force_refresh = false;
    let mut auth_retried = false;
    let file_name = format!("archery-{}.fit", id_hex(session));
    // A transient failure: wait for the next backoff, or give up.
    macro_rules! retry_or_give_up {
        () => {
            match waits.next() {
                Some(d) => {
                    tokio::time::sleep(*d).await;
                    continue;
                }
                None => return Ok(not_sent(NotSentReason::GaveUp)),
            }
        };
    }
    loop {
        // Reloaded every attempt: the user may disconnect or reconnect
        // during a backoff.
        let Some(rec) = store.garmin(user)? else {
            return Ok(disconnected());
        };
        if rec.needs_reconnect {
            return Ok(not_sent(NotSentReason::NeedsReconnect));
        }
        let Some(plain) = vault::open_blob(dek, user, &rec.blob) else {
            // A newer connection has its own key; this job's is just stale.
            if rec.connected_unix >= enqueued_unix {
                return Ok(disconnected());
            }
            return Ok(not_sent(NotSentReason::PasskeyNotLinked));
        };
        let Ok(mut tokens) = serde_json::from_slice::<GarminTokens>(&plain) else {
            return Ok(not_sent(NotSentReason::GaveUp));
        };
        drop(plain);
        // The blob this job last saw: every write to the record is a
        // compare-and-set against it, so a reconnect is never overwritten.
        let mut current: Sealed = rec.blob;

        if force_refresh || tokens.needs_refresh(now_unix()) {
            match garmin.refresh(&tokens).await {
                Ok(fresh) => {
                    let plain = Zeroizing::new(
                        serde_json::to_vec(&fresh).expect("tokens serialise to JSON"),
                    );
                    let sealed = vault::seal_blob(dek, user, &plain);
                    if !store.update_garmin_blob(user, &current, &sealed)? {
                        return Ok(disconnected());
                    }
                    current = sealed;
                    tokens = fresh;
                    force_refresh = false;
                }
                Err(GarminError::Transient) => retry_or_give_up!(),
                Err(GarminError::AuthRejected) => return reconnect(store, user, &current),
                Err(_) => return Ok(not_sent(NotSentReason::GaveUp)),
            }
        }

        let Some(s) = store.session(user, session)? else {
            return Ok(End::Drop);
        };
        let fit = crate::fit::encode(&crate::export::activity(&s));
        match garmin.upload(&tokens, &file_name, fit).await {
            Ok(
                UploadOutcome::Uploaded { activity_id } | UploadOutcome::Duplicate { activity_id },
            ) => {
                return Ok(End::Status(GarminStatus::Sent {
                    at_unix: now_unix(),
                    activity_id,
                }));
            }
            Err(GarminError::Transient) => retry_or_give_up!(),
            Err(GarminError::AuthRejected) if !auth_retried => {
                // The access token may have been revoked early: refresh once.
                auth_retried = true;
                force_refresh = true;
            }
            Err(GarminError::AuthRejected) => return reconnect(store, user, &current),
            Err(_) => return Ok(not_sent(NotSentReason::GaveUp)),
        }
    }
}

/// Flags the connection this job used as signed out — unless it has been
/// replaced or removed meanwhile, in which case the job just stops.
fn reconnect(store: &Store, user: Id, expected: &Sealed) -> Result<End, StoreError> {
    if store.set_garmin_needs_reconnect(user, expected)? {
        Ok(not_sent(NotSentReason::NeedsReconnect))
    } else {
        Ok(disconnected())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calc::{BowParams, BowType, compute};
    use crate::garmin::fake::FakeGarmin;
    use crate::model::{Session, new_id};
    use crate::store::GarminRec;
    use std::sync::Mutex;

    const PRF: [u8; 32] = [9u8; 32];
    const CRED: &[u8] = b"cred";

    struct Env {
        store: Store,
        fake: Arc<FakeGarmin>,
        user: Id,
        session: Session,
        /// Wrap of the job's DEK, so a test can get a second copy of it.
        wrap: vault::Sealed,
        _f: tempfile::NamedTempFile,
    }

    impl Env {
        fn new(tokens: &GarminTokens) -> Env {
            let f = tempfile::NamedTempFile::new().unwrap();
            let store = Store::open(f.path()).unwrap();
            let user = store.create_user(0).unwrap();
            let params = BowParams {
                bow_type: BowType::Recurve,
                peak_lb: 40.0,
                holding_lb: 40.0,
                draw_length_in: 28.0,
                rig_kg: 0.0,
                hold_s: 15.0,
            };
            let session = Session {
                id: new_id(),
                bow_id: new_id(),
                bow_name: "Bow".into(),
                params: params.clone(),
                start_unix: 1_766_000_000,
                utc_offset_min: 60,
                duration_s: 3600,
                end_size: 6,
                shots: 60,
                result: compute(&params, 60),
                created_unix: 1_766_000_000,
                exported_unix: None,
                garmin: Some(GarminStatus::Sending { since_unix: 1 }),
            };
            store.put_session(user, &session).unwrap();
            let dek = vault::new_dek();
            let plain = serde_json::to_vec(tokens).unwrap();
            let rec = GarminRec {
                blob: vault::seal_blob(&dek, user, &plain),
                needs_reconnect: false,
                connected_unix: 0,
            };
            let wrap = vault::wrap_dek(&PRF, user, CRED, &dek);
            store
                .put_garmin(user, &rec, &[(CRED.to_vec(), wrap.clone())])
                .unwrap();
            Env {
                store,
                fake: Arc::new(FakeGarmin::new()),
                user,
                session,
                wrap,
                _f: f,
            }
        }

        fn dek(&self) -> Dek {
            vault::unwrap_dek(&PRF, self.user, CRED, &self.wrap).unwrap()
        }

        fn job(&self) -> Job {
            Job {
                user: self.user,
                session: self.session.id,
                dek: self.dek(),
            }
        }

        async fn run(&self) {
            let backoff = [Duration::ZERO, Duration::ZERO];
            run_job(&self.store, &*self.fake, &backoff, self.job(), now_unix()).await;
        }

        fn stored(&self) -> Option<Session> {
            self.store.session(self.user, self.session.id).unwrap()
        }

        fn status(&self) -> Option<GarminStatus> {
            self.stored().unwrap().garmin
        }

        fn fit(&self) -> Vec<u8> {
            crate::fit::encode(&crate::export::activity(&self.session))
        }

        fn file_name(&self) -> String {
            format!("archery-{}.fit", id_hex(self.session.id))
        }

        fn stored_tokens(&self) -> GarminTokens {
            let rec = self.store.garmin(self.user).unwrap().unwrap();
            let plain = vault::open_blob(&self.dek(), self.user, &rec.blob).unwrap();
            serde_json::from_slice(&plain).unwrap()
        }
    }

    fn uploaded(id: &str) -> Result<UploadOutcome, GarminError> {
        Ok(UploadOutcome::Uploaded {
            activity_id: Some(id.into()),
        })
    }

    fn not_sent(reason: NotSentReason) -> Option<GarminStatus> {
        Some(GarminStatus::NotSent { reason })
    }

    fn expired(tag: &str) -> GarminTokens {
        let mut t = FakeGarmin::tokens(tag);
        t.access_expires_at = now_unix() - 10;
        t
    }

    #[tokio::test]
    async fn uploads_and_marks_sent() {
        let e = Env::new(&FakeGarmin::tokens("old"));
        e.fake.push_upload(uploaded("42"));
        e.run().await;
        let s = e.stored().unwrap();
        match s.garmin {
            Some(GarminStatus::Sent {
                activity_id,
                at_unix,
            }) => {
                assert_eq!(activity_id.as_deref(), Some("42"));
                assert_eq!(s.exported_unix, Some(at_unix));
            }
            other => panic!("unexpected status {other:?}"),
        }
        let ups = e.fake.uploads();
        assert_eq!(ups.len(), 1);
        assert_eq!(ups[0].fit, e.fit());
        assert_eq!(ups[0].file_name, e.file_name());
        assert_eq!(ups[0].access_token, "old-access-token");
        assert!(e.fake.refreshes().is_empty());
    }

    #[tokio::test]
    async fn duplicate_counts_as_sent() {
        let e = Env::new(&FakeGarmin::tokens("old"));
        e.fake.push_upload(Ok(UploadOutcome::Duplicate {
            activity_id: Some("7".into()),
        }));
        e.run().await;
        assert!(matches!(
            e.status(),
            Some(GarminStatus::Sent { activity_id: Some(ref a), .. }) if a == "7"
        ));
        assert!(e.stored().unwrap().exported_unix.is_some());
        assert_eq!(e.fake.uploads().len(), 1);
    }

    #[tokio::test]
    async fn transient_then_success() {
        let e = Env::new(&FakeGarmin::tokens("old"));
        e.fake.push_upload(Err(GarminError::Transient));
        e.fake.push_upload(uploaded("1"));
        e.run().await;
        assert!(matches!(e.status(), Some(GarminStatus::Sent { .. })));
        let ups = e.fake.uploads();
        assert_eq!(ups.len(), 2);
        assert!(ups.iter().all(|u| u.fit == e.fit()));
    }

    #[tokio::test]
    async fn gives_up_after_backoff() {
        let e = Env::new(&FakeGarmin::tokens("old"));
        for _ in 0..3 {
            e.fake.push_upload(Err(GarminError::Transient));
        }
        e.fake.push_upload(uploaded("never"));
        e.run().await;
        assert_eq!(e.status(), not_sent(NotSentReason::GaveUp));
        // One attempt plus one per backoff entry.
        assert_eq!(e.fake.uploads().len(), 3);
        assert!(e.stored().unwrap().exported_unix.is_none());
    }

    #[tokio::test]
    async fn permanent_errors_give_up_at_once() {
        for err in [
            GarminError::BadCredentials,
            GarminError::Blocked,
            GarminError::Protocol,
        ] {
            let e = Env::new(&FakeGarmin::tokens("old"));
            e.fake.push_upload(Err(err));
            e.run().await;
            assert_eq!(e.status(), not_sent(NotSentReason::GaveUp), "{err:?}");
            assert_eq!(e.fake.uploads().len(), 1);
        }
    }

    #[tokio::test]
    async fn refresh_persists_new_tokens() {
        let e = Env::new(&expired("old"));
        e.fake.push_refresh(Ok(FakeGarmin::tokens("new")));
        e.fake.push_upload(uploaded("1"));
        e.run().await;
        assert_eq!(e.fake.refreshes(), vec!["old-access-token".to_string()]);
        let ups = e.fake.uploads();
        assert_eq!(ups.len(), 1);
        assert_eq!(ups[0].access_token, "new-access-token");
        assert_eq!(e.stored_tokens().access_token, "new-access-token");
        assert_eq!(e.stored_tokens().refresh_token, "new-refresh-token");
        assert!(matches!(e.status(), Some(GarminStatus::Sent { .. })));
    }

    #[tokio::test]
    async fn transient_refresh_is_retried() {
        let e = Env::new(&expired("old"));
        e.fake.push_refresh(Err(GarminError::Transient));
        e.fake.push_refresh(Ok(FakeGarmin::tokens("new")));
        e.fake.push_upload(uploaded("1"));
        e.run().await;
        assert_eq!(e.fake.refreshes().len(), 2);
        assert_eq!(e.fake.uploads().len(), 1);
        assert!(matches!(e.status(), Some(GarminStatus::Sent { .. })));
    }

    #[tokio::test]
    async fn auth_rejected_sets_needs_reconnect() {
        // Rejected upload -> one refresh -> rejected again.
        let e = Env::new(&FakeGarmin::tokens("old"));
        e.fake.push_upload(Err(GarminError::AuthRejected));
        e.fake.push_refresh(Ok(FakeGarmin::tokens("new")));
        e.fake.push_upload(Err(GarminError::AuthRejected));
        e.run().await;
        assert_eq!(e.status(), not_sent(NotSentReason::NeedsReconnect));
        assert!(e.store.garmin(e.user).unwrap().unwrap().needs_reconnect);
        assert_eq!(e.fake.refreshes().len(), 1);
        let ups = e.fake.uploads();
        assert_eq!(ups.len(), 2);
        assert_eq!(ups[1].access_token, "new-access-token");
    }

    #[tokio::test]
    async fn auth_rejected_upload_recovers_after_refresh() {
        let e = Env::new(&FakeGarmin::tokens("old"));
        e.fake.push_upload(Err(GarminError::AuthRejected));
        e.fake.push_refresh(Ok(FakeGarmin::tokens("new")));
        e.fake.push_upload(uploaded("1"));
        e.run().await;
        assert!(matches!(e.status(), Some(GarminStatus::Sent { .. })));
        assert!(!e.store.garmin(e.user).unwrap().unwrap().needs_reconnect);
        assert_eq!(e.stored_tokens().access_token, "new-access-token");
    }

    #[tokio::test]
    async fn auth_rejected_on_refresh_sets_needs_reconnect() {
        let e = Env::new(&expired("old"));
        e.fake.push_refresh(Err(GarminError::AuthRejected));
        e.run().await;
        assert_eq!(e.status(), not_sent(NotSentReason::NeedsReconnect));
        assert!(e.store.garmin(e.user).unwrap().unwrap().needs_reconnect);
        assert!(e.fake.uploads().is_empty());
    }

    #[tokio::test]
    async fn flagged_record_skips_garmin() {
        let e = Env::new(&FakeGarmin::tokens("old"));
        let blob = e.store.garmin(e.user).unwrap().unwrap().blob;
        e.store.set_garmin_needs_reconnect(e.user, &blob).unwrap();
        e.run().await;
        assert_eq!(e.status(), not_sent(NotSentReason::NeedsReconnect));
        assert!(e.fake.uploads().is_empty());
        assert!(e.fake.refreshes().is_empty());
    }

    #[tokio::test]
    async fn wrong_dek_marks_passkey_not_linked() {
        let e = Env::new(&FakeGarmin::tokens("old"));
        let job = Job {
            user: e.user,
            session: e.session.id,
            dek: vault::new_dek(),
        };
        run_job(&e.store, &*e.fake, &[], job, now_unix()).await;
        assert_eq!(e.status(), not_sent(NotSentReason::PasskeyNotLinked));
        assert!(e.fake.uploads().is_empty());
    }

    #[tokio::test]
    async fn disconnected_mid_queue_drops_job() {
        let e = Env::new(&FakeGarmin::tokens("old"));
        e.fake.push_upload(uploaded("1"));
        e.store.delete_garmin(e.user).unwrap();
        e.run().await;
        assert!(e.store.garmin(e.user).unwrap().is_none());
        assert!(e.fake.uploads().is_empty());
        // Not left "Sending" forever.
        assert_eq!(e.status(), not_sent(NotSentReason::Interrupted));
    }

    #[tokio::test]
    async fn disconnected_during_refresh_drops_job() {
        // The fake's refresh deletes the record, as if the user disconnected
        // while the refresh was in flight.
        struct DisconnectingRefresh {
            store: Store,
            user: Id,
            inner: Arc<FakeGarmin>,
        }
        impl GarminApi for DisconnectingRefresh {
            fn sign_in<'a>(
                &'a self,
                e: &'a str,
                p: &'a str,
            ) -> crate::garmin::BoxFuture<'a, Result<crate::garmin::SignIn, GarminError>>
            {
                self.inner.sign_in(e, p)
            }
            fn submit_mfa<'a>(
                &'a self,
                m: crate::garmin::MfaPending,
                c: &'a str,
            ) -> crate::garmin::BoxFuture<'a, Result<GarminTokens, GarminError>> {
                self.inner.submit_mfa(m, c)
            }
            fn refresh<'a>(
                &'a self,
                t: &'a GarminTokens,
            ) -> crate::garmin::BoxFuture<'a, Result<GarminTokens, GarminError>> {
                self.store.delete_garmin(self.user).unwrap();
                self.inner.refresh(t)
            }
            fn upload<'a>(
                &'a self,
                t: &'a GarminTokens,
                n: &'a str,
                f: Vec<u8>,
            ) -> crate::garmin::BoxFuture<'a, Result<UploadOutcome, GarminError>> {
                self.inner.upload(t, n, f)
            }
        }
        let e = Env::new(&expired("old"));
        e.fake.push_refresh(Ok(FakeGarmin::tokens("new")));
        e.fake.push_upload(uploaded("1"));
        let api = DisconnectingRefresh {
            store: e.store.clone(),
            user: e.user,
            inner: e.fake.clone(),
        };
        run_job(&e.store, &api, &[], e.job(), now_unix()).await;
        assert_eq!(e.fake.refreshes().len(), 1);
        assert!(e.fake.uploads().is_empty());
        assert!(e.store.garmin(e.user).unwrap().is_none());
        assert_eq!(e.status(), not_sent(NotSentReason::Interrupted));
    }

    /// Replaces the user's connection as the connect handler does: a new
    /// DEK, a new blob, connected now.
    fn reconnect_now(store: &Store, user: Id) -> GarminRec {
        let dek = vault::new_dek();
        let plain = serde_json::to_vec(&FakeGarmin::tokens("fresh")).unwrap();
        let rec = GarminRec {
            blob: vault::seal_blob(&dek, user, &plain),
            needs_reconnect: false,
            connected_unix: now_unix(),
        };
        let wrap = vault::wrap_dek(&PRF, user, CRED, &dek);
        store
            .put_garmin(user, &rec, &[(CRED.to_vec(), wrap)])
            .unwrap();
        rec
    }

    /// The fake, with a hook run before each refresh and each upload (given
    /// the 0-based call number), e.g. to reconnect while a call is in flight.
    struct Hooked {
        inner: Arc<FakeGarmin>,
        on_refresh: Box<dyn Fn(usize) + Send + Sync>,
        on_upload: Box<dyn Fn(usize) + Send + Sync>,
        refreshes: std::sync::atomic::AtomicUsize,
        uploads: std::sync::atomic::AtomicUsize,
    }

    impl Hooked {
        fn new(
            inner: Arc<FakeGarmin>,
            on_refresh: impl Fn(usize) + Send + Sync + 'static,
            on_upload: impl Fn(usize) + Send + Sync + 'static,
        ) -> Hooked {
            Hooked {
                inner,
                on_refresh: Box::new(on_refresh),
                on_upload: Box::new(on_upload),
                refreshes: Default::default(),
                uploads: Default::default(),
            }
        }
    }

    impl GarminApi for Hooked {
        fn sign_in<'a>(
            &'a self,
            e: &'a str,
            p: &'a str,
        ) -> crate::garmin::BoxFuture<'a, Result<crate::garmin::SignIn, GarminError>> {
            self.inner.sign_in(e, p)
        }
        fn submit_mfa<'a>(
            &'a self,
            m: crate::garmin::MfaPending,
            c: &'a str,
        ) -> crate::garmin::BoxFuture<'a, Result<GarminTokens, GarminError>> {
            self.inner.submit_mfa(m, c)
        }
        fn refresh<'a>(
            &'a self,
            t: &'a GarminTokens,
        ) -> crate::garmin::BoxFuture<'a, Result<GarminTokens, GarminError>> {
            use std::sync::atomic::Ordering;
            (self.on_refresh)(self.refreshes.fetch_add(1, Ordering::SeqCst));
            self.inner.refresh(t)
        }
        fn upload<'a>(
            &'a self,
            t: &'a GarminTokens,
            n: &'a str,
            f: Vec<u8>,
        ) -> crate::garmin::BoxFuture<'a, Result<UploadOutcome, GarminError>> {
            use std::sync::atomic::Ordering;
            (self.on_upload)(self.uploads.fetch_add(1, Ordering::SeqCst));
            self.inner.upload(t, n, f)
        }
    }

    #[tokio::test]
    async fn reconnect_during_refresh_keeps_new_connection() {
        let e = Env::new(&expired("old"));
        e.fake.push_refresh(Ok(FakeGarmin::tokens("new")));
        e.fake.push_upload(uploaded("1"));
        let fresh = Arc::new(Mutex::new(None));
        let (store, user, slot) = (e.store.clone(), e.user, fresh.clone());
        let api = Hooked::new(
            e.fake.clone(),
            move |_| *slot.lock().unwrap() = Some(reconnect_now(&store, user)),
            |_| {},
        );
        run_job(&e.store, &api, &[], e.job(), now_unix()).await;
        let fresh = fresh.lock().unwrap().clone().unwrap();
        assert_eq!(e.store.garmin(e.user).unwrap(), Some(fresh));
        assert!(e.fake.uploads().is_empty());
        assert_eq!(e.status(), not_sent(NotSentReason::Interrupted));
    }

    #[tokio::test]
    async fn reconnect_during_rejected_upload_does_not_flag_new_connection() {
        // Upload rejected -> refresh -> upload rejected again, but the user
        // reconnected while that second upload was in flight.
        let e = Env::new(&FakeGarmin::tokens("old"));
        e.fake.push_upload(Err(GarminError::AuthRejected));
        e.fake.push_refresh(Ok(FakeGarmin::tokens("new")));
        e.fake.push_upload(Err(GarminError::AuthRejected));
        let fresh = Arc::new(Mutex::new(None));
        let (store, user, slot) = (e.store.clone(), e.user, fresh.clone());
        let api = Hooked::new(
            e.fake.clone(),
            |_| {},
            move |n| {
                if n == 1 {
                    *slot.lock().unwrap() = Some(reconnect_now(&store, user));
                }
            },
        );
        run_job(&e.store, &api, &[], e.job(), now_unix()).await;
        let fresh = fresh.lock().unwrap().clone().unwrap();
        let rec = e.store.garmin(e.user).unwrap().unwrap();
        assert!(!rec.needs_reconnect);
        assert_eq!(rec, fresh);
        assert_eq!(e.fake.uploads().len(), 2);
        assert_eq!(e.status(), not_sent(NotSentReason::Interrupted));
    }

    #[tokio::test]
    async fn reconnect_during_rejected_refresh_does_not_flag_new_connection() {
        let e = Env::new(&expired("old"));
        e.fake.push_refresh(Err(GarminError::AuthRejected));
        let (store, user) = (e.store.clone(), e.user);
        let api = Hooked::new(
            e.fake.clone(),
            move |_| {
                reconnect_now(&store, user);
            },
            |_| {},
        );
        run_job(&e.store, &api, &[], e.job(), now_unix()).await;
        assert!(!e.store.garmin(e.user).unwrap().unwrap().needs_reconnect);
        assert_eq!(e.status(), not_sent(NotSentReason::Interrupted));
    }

    #[tokio::test]
    async fn reconnect_before_job_runs_is_interrupted_not_unlinked() {
        let e = Env::new(&FakeGarmin::tokens("old"));
        e.fake.push_upload(uploaded("1"));
        let job = e.job();
        let enqueued = now_unix();
        let fresh = reconnect_now(&e.store, e.user);
        run_job(&e.store, &*e.fake, &[], job, enqueued).await;
        assert_eq!(e.status(), not_sent(NotSentReason::Interrupted));
        assert_eq!(e.store.garmin(e.user).unwrap(), Some(fresh));
        assert!(e.fake.uploads().is_empty());
    }

    #[tokio::test]
    async fn one_jobs_backoff_does_not_hold_up_another() {
        let e = Env::new(&FakeGarmin::tokens("old"));
        let mut second = e.session.clone();
        second.id = crate::model::new_id();
        e.store.put_session(e.user, &second).unwrap();
        // Whichever job uploads first waits a long backoff; the other must
        // still finish promptly.
        e.fake.push_upload(Err(GarminError::Transient));
        e.fake.push_upload(uploaded("2"));
        let u = Uploader::new(
            e.store.clone(),
            e.fake.clone(),
            vec![Duration::from_secs(3600)],
        );
        u.enqueue(e.job());
        u.enqueue(Job {
            user: e.user,
            session: second.id,
            dek: e.dek(),
        });
        let sent = || {
            [e.session.id, second.id]
                .iter()
                .filter(|id| {
                    matches!(
                        e.store.session(e.user, **id).unwrap().unwrap().garmin,
                        Some(GarminStatus::Sent { .. })
                    )
                })
                .count()
        };
        for _ in 0..200 {
            if sent() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(sent(), 1);
        assert_eq!(e.fake.uploads().len(), 2);
    }

    #[test]
    fn sending_stale_threshold() {
        // The whole retry window (42.5 min) plus a 10 minute margin.
        assert_eq!(SENDING_STALE_AFTER, Duration::from_secs(3150));
        let limit = SENDING_STALE_AFTER.as_secs() as i64;
        assert!(!sending_is_stale(1_000, 1_000 + limit));
        assert!(sending_is_stale(1_000, 1_000 + limit + 1));
        assert!(!sending_is_stale(1_000, 900));
    }

    #[tokio::test]
    async fn deleted_user_mid_queue_is_noop() {
        let e = Env::new(&FakeGarmin::tokens("old"));
        e.fake.push_upload(uploaded("1"));
        e.store.delete_user(e.user).unwrap();
        e.run().await;
        assert!(e.stored().is_none());
        assert!(e.store.garmin(e.user).unwrap().is_none());
        assert!(e.fake.uploads().is_empty());
    }

    #[tokio::test]
    async fn missing_session_drops_job() {
        let e = Env::new(&FakeGarmin::tokens("old"));
        e.fake.push_upload(uploaded("1"));
        e.store.delete_session(e.user, e.session.id).unwrap();
        e.run().await;
        assert!(e.stored().is_none());
        assert!(e.fake.uploads().is_empty());
    }

    #[tokio::test]
    async fn enqueue_runs_jobs_in_background() {
        let e = Env::new(&FakeGarmin::tokens("old"));
        e.fake.push_upload(uploaded("1"));
        let u = Uploader::new(
            e.store.clone(),
            e.fake.clone(),
            vec![Duration::ZERO, Duration::ZERO],
        );
        u.enqueue(e.job());
        for _ in 0..200 {
            if matches!(e.status(), Some(GarminStatus::Sent { .. })) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(matches!(e.status(), Some(GarminStatus::Sent { .. })));
        assert_eq!(e.fake.uploads().len(), 1);
    }

    #[test]
    fn new_needs_no_runtime() {
        let f = tempfile::NamedTempFile::new().unwrap();
        let store = Store::open(f.path()).unwrap();
        let _ = Uploader::new(store, Arc::new(FakeGarmin::new()), BACKOFF.to_vec());
    }

    #[test]
    fn prepare_store_marks_interrupted() {
        let e = Env::new(&FakeGarmin::tokens("old"));
        assert_eq!(prepare_store(&e.store).unwrap(), 1);
        assert_eq!(e.status(), not_sent(NotSentReason::Interrupted));
        assert_eq!(prepare_store(&e.store).unwrap(), 0);
    }

    #[test]
    fn production_backoff() {
        assert_eq!(
            BACKOFF,
            [
                Duration::from_secs(30),
                Duration::from_secs(120),
                Duration::from_secs(600),
                Duration::from_secs(1800),
            ]
        );
    }
}
