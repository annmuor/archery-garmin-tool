mod web_common;

use archery_journal::model::id_hex;
use axum::http::StatusCode;
use std::io::Read;
use web_common::*;

const COMPOUND: &str =
    "name=Hoyt&bow_type=compound&peak_lb=60&holding_lb=12&rig_weight=4&rig_unit=kg";

/// Signs in, creates the compound bow and `n` sessions (one per day from 1 Dec).
async fn setup(t: &TestApp, n: u32) -> (archery_journal::model::Id, String) {
    let (user, cookie) = signed_in(&t.store);
    send(&t.app, post_form("/bows", Some(&cookie), COMPOUND)).await;
    let bow = t.store.bows(user).unwrap()[0].id;
    for d in 1..=n {
        let form = format!(
            "bow_id={}&start=2026-12-{d:02}T10:30&utc_offset_min=120&end_size=6&shots=120",
            id_hex(bow)
        );
        let (st, _, body) = send(&t.app, post_form("/sessions", Some(&cookie), &form)).await;
        assert_eq!(st, StatusCode::SEE_OTHER, "{body}");
    }
    (user, cookie)
}

fn field(
    recs: &[fitparser::FitDataRecord],
    kind: fitparser::profile::MesgNum,
    name: &str,
) -> fitparser::Value {
    recs.iter()
        .find(|r| r.kind() == kind)
        .unwrap()
        .fields()
        .iter()
        .find(|f| f.name() == name)
        .unwrap()
        .value()
        .clone()
}

#[tokio::test]
async fn fit_decodes_with_archery_sport_and_kcal() {
    let t = test_app();
    let (user, cookie) = setup(&t, 1).await;
    let id = id_hex(t.store.sessions(user).unwrap()[0].id);
    let (st, h, bytes) =
        send_bytes(&t.app, get(&format!("/sessions/{id}/fit"), Some(&cookie))).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(h["content-type"], "application/vnd.ant.fit");
    assert_eq!(
        h["content-disposition"],
        "attachment; filename=\"archery-20261201-1030.fit\""
    );
    let recs = fitparser::from_bytes(&bytes).unwrap();
    use fitparser::profile::MesgNum;
    assert_eq!(
        field(&recs, MesgNum::Session, "total_calories"),
        fitparser::Value::UInt16(21)
    );
    assert_eq!(
        field(&recs, MesgNum::Session, "sport"),
        fitparser::Value::String("archery".into())
    );
}

#[tokio::test]
async fn download_same_session_twice_identical_bytes_and_marks_exported() {
    let t = test_app();
    let (user, cookie) = setup(&t, 1).await;
    let id = id_hex(t.store.sessions(user).unwrap()[0].id);
    let (_, _, first) =
        send_bytes(&t.app, get(&format!("/sessions/{id}/fit"), Some(&cookie))).await;
    let exported = t.store.sessions(user).unwrap()[0].exported_unix;
    assert!(exported.is_some());
    let (_, _, second) =
        send_bytes(&t.app, get(&format!("/sessions/{id}/fit"), Some(&cookie))).await;
    assert_eq!(first, second);
    assert_eq!(
        t.store.sessions(user).unwrap()[0].exported_unix,
        exported,
        "first export time kept"
    );
}

#[tokio::test]
async fn zip_contains_pending_only_and_marks_them() {
    let t = test_app();
    let (user, cookie) = setup(&t, 3).await;
    // Export the newest (3 Dec) on its own first.
    let newest = id_hex(t.store.sessions(user).unwrap()[0].id);
    send_bytes(
        &t.app,
        get(&format!("/sessions/{newest}/fit"), Some(&cookie)),
    )
    .await;
    let (st, h, bytes) = send_bytes(&t.app, get("/export/pending.zip", Some(&cookie))).await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(h["content-type"], "application/zip");
    assert!(
        h["content-disposition"]
            .to_str()
            .unwrap()
            .starts_with("attachment; filename=\"archery-pending-")
    );
    let mut ar = zip::ZipArchive::new(std::io::Cursor::new(bytes)).unwrap();
    let names: Vec<String> = (0..ar.len())
        .map(|i| ar.by_index(i).unwrap().name().unwrap().to_string())
        .collect();
    assert_eq!(
        names,
        ["archery-20261201-1030.fit", "archery-20261202-1030.fit"]
    );
    let mut f = Vec::new();
    ar.by_index(0).unwrap().read_to_end(&mut f).unwrap();
    assert!(fitparser::from_bytes(&f).is_ok());
    assert!(
        t.store
            .sessions(user)
            .unwrap()
            .iter()
            .all(|s| s.exported_unix.is_some())
    );
    // Nothing pending any more → back to the list.
    let (st, h, _) = send_bytes(&t.app, get("/export/pending.zip", Some(&cookie))).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(location(&h), "/sessions");
}

#[tokio::test]
async fn other_users_fit_is_404() {
    let t = test_app();
    let (user, _) = setup(&t, 1).await;
    let id = id_hex(t.store.sessions(user).unwrap()[0].id);
    let (_, other) = signed_in(&t.store);
    let (st, _, _) = send_bytes(&t.app, get(&format!("/sessions/{id}/fit"), Some(&other))).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _, _) = send_bytes(&t.app, get("/export/pending.zip", Some(&other))).await;
    assert_eq!(st, StatusCode::SEE_OTHER, "other user has nothing pending");
    assert!(t.store.sessions(user).unwrap()[0].exported_unix.is_none());
}

#[tokio::test]
async fn downloads_require_login() {
    let t = test_app();
    let (st, h, _) = send_bytes(&t.app, get("/export/pending.zip", None)).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(location(&h), "/signin");
}

#[tokio::test]
async fn cross_site_download_refused_and_not_marked() {
    let t = test_app();
    let (user, cookie) = setup(&t, 1).await;
    let id = id_hex(t.store.sessions(user).unwrap()[0].id);
    for path in [
        format!("/sessions/{id}/fit"),
        "/export/pending.zip".to_string(),
    ] {
        let req = axum::http::Request::get(&path)
            .header("cookie", &cookie)
            .header("sec-fetch-site", "cross-site")
            .body(axum::body::Body::empty())
            .unwrap();
        let (st, _, _) = send_bytes(&t.app, req).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "{path}");
    }
    assert!(t.store.sessions(user).unwrap()[0].exported_unix.is_none());
    // Same-origin (and browsers that don't send the header) still work.
    let req = axum::http::Request::get(format!("/sessions/{id}/fit"))
        .header("cookie", &cookie)
        .header("sec-fetch-site", "same-origin")
        .body(axum::body::Body::empty())
        .unwrap();
    let (st, _, _) = send_bytes(&t.app, req).await;
    assert_eq!(st, StatusCode::OK);
}
