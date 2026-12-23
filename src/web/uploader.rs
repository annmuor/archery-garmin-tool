//! Background Garmin upload worker: one job at a time, retried with backoff.
//!
//! The caller sets the session to `Sending` and hands over the unlocked DEK;
//! the worker owns it for the life of the job and drops it when the job ends.
//! The retry queue is in memory only and never shown to the user.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::garmin::{GarminApi, GarminError, GarminTokens, UploadOutcome};
use crate::model::{GarminStatus, Id, NotSentReason, id_hex};
use crate::store::{Store, StoreError};
use crate::vault::{self, Dek};

use super::now_unix;

/// Waits between attempts after a transient failure; one retry per entry.
pub const BACKOFF: [Duration; 4] = [
    Duration::from_secs(30),
    Duration::from_secs(2 * 60),
    Duration::from_secs(10 * 60),
    Duration::from_secs(30 * 60),
];

pub struct Job {
    pub user: Id,
    pub session: Id,
    pub dek: Dek,
}

struct Worker {
    rx: mpsc::UnboundedReceiver<Job>,
    store: Store,
    garmin: Arc<dyn GarminApi>,
    backoff: Vec<Duration>,
}

#[derive(Clone)]
pub struct Uploader {
    tx: mpsc::UnboundedSender<Job>,
    /// The not-yet-started worker; taken and spawned on the first enqueue
    /// (so building the state needs no tokio runtime).
    idle: Arc<Mutex<Option<Worker>>>,
}

impl Uploader {
    /// An uploader whose worker task starts on the first [`enqueue`](Self::enqueue).
    pub fn new(store: Store, garmin: Arc<dyn GarminApi>, backoff: Vec<Duration>) -> Uploader {
        let (tx, rx) = mpsc::unbounded_channel();
        Uploader {
            tx,
            idle: Arc::new(Mutex::new(Some(Worker {
                rx,
                store,
                garmin,
                backoff,
            }))),
        }
    }

    /// Like [`new`](Self::new) but starts the worker now. Must be called
    /// inside a tokio runtime.
    pub fn spawn(store: Store, garmin: Arc<dyn GarminApi>, backoff: Vec<Duration>) -> Uploader {
        let u = Self::new(store, garmin, backoff);
        u.start();
        u
    }

    /// Queues an upload. The caller has already set the session to `Sending`.
    /// Must be called inside a tokio runtime (any request handler is).
    pub fn enqueue(&self, job: Job) {
        if self.tx.send(job).is_err() {
            // Only if the worker task is gone; the DEK was dropped with the job.
            tracing::error!("garmin upload: worker not running, job dropped");
            return;
        }
        self.start();
    }

    fn start(&self) {
        let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        if idle.is_none() {
            return;
        }
        match tokio::runtime::Handle::try_current() {
            Ok(h) => {
                let w = idle.take().expect("checked above");
                h.spawn(worker(w));
            }
            Err(_) => tracing::error!("garmin upload: no tokio runtime, worker not started"),
        }
    }
}

async fn worker(mut w: Worker) {
    while let Some(job) = w.rx.recv().await {
        let (store, garmin, backoff) = (w.store.clone(), w.garmin.clone(), w.backoff.clone());
        // A separate task, so a panic in one job does not stop the queue.
        let r = tokio::spawn(async move { run_job(&store, &*garmin, &backoff, job).await }).await;
        if r.is_err() {
            tracing::error!("garmin upload: job panicked");
        }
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

/// The Garmin record is gone (disconnected, or the user was deleted). The
/// session, if it still exists, must not stay "Sending"; writing the status
/// never recreates a deleted session.
fn disconnected() -> End {
    not_sent(NotSentReason::Interrupted)
}

/// Runs one job to completion (all attempts). The DEK is dropped on return.
pub(crate) async fn run_job(store: &Store, garmin: &dyn GarminApi, backoff: &[Duration], job: Job) {
    let Job { user, session, dek } = job;
    let end = match attempts(store, garmin, backoff, user, session, &dek).await {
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
                        tracing::info!("garmin upload: stopped (disconnected or deleted)")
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
        // Reloaded every attempt: the user may disconnect during a backoff.
        let Some(rec) = store.garmin(user)? else {
            return Ok(disconnected());
        };
        if rec.needs_reconnect {
            return Ok(not_sent(NotSentReason::NeedsReconnect));
        }
        let Some(plain) = vault::open_blob(dek, user, &rec.blob) else {
            return Ok(not_sent(NotSentReason::PasskeyNotLinked));
        };
        let Ok(mut tokens) = serde_json::from_slice::<GarminTokens>(&plain) else {
            return Ok(not_sent(NotSentReason::GaveUp));
        };
        drop(plain);

        if force_refresh || tokens.needs_refresh(now_unix()) {
            match garmin.refresh(&tokens).await {
                Ok(fresh) => {
                    let plain = Zeroizing::new(
                        serde_json::to_vec(&fresh).expect("tokens serialise to JSON"),
                    );
                    if !store.update_garmin_blob(user, &vault::seal_blob(dek, user, &plain))? {
                        return Ok(disconnected());
                    }
                    tokens = fresh;
                    force_refresh = false;
                }
                Err(GarminError::Transient) => retry_or_give_up!(),
                Err(GarminError::AuthRejected) => return reconnect(store, user),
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
            Err(GarminError::AuthRejected) => return reconnect(store, user),
            Err(_) => return Ok(not_sent(NotSentReason::GaveUp)),
        }
    }
}

fn reconnect(store: &Store, user: Id) -> Result<End, StoreError> {
    if store.set_garmin_needs_reconnect(user)? {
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
            run_job(&self.store, &*self.fake, &backoff, self.job()).await;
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
        e.store.set_garmin_needs_reconnect(e.user).unwrap();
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
        run_job(&e.store, &*e.fake, &[], job).await;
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
        run_job(&e.store, &api, &[], e.job()).await;
        assert_eq!(e.fake.refreshes().len(), 1);
        assert!(e.fake.uploads().is_empty());
        assert!(e.store.garmin(e.user).unwrap().is_none());
        assert_eq!(e.status(), not_sent(NotSentReason::Interrupted));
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
