mod web_common;

use archery_journal::calc::BowType;
use archery_journal::model::id_hex;
use axum::http::StatusCode;
use web_common::*;

const COMPOUND: &str = "name=Hoyt&bow_type=compound&peak_lb=60&holding_lb=12&draw_length_in=28&rig_weight=4&rig_unit=kg&hold_s=15";

#[tokio::test]
async fn create_and_list_bow() {
    let t = test_app();
    let (user, cookie) = signed_in(&t.store);
    let (st, h, _) = send(&t.app, post_form("/bows", Some(&cookie), COMPOUND)).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    let bows = t.store.bows(user).unwrap();
    assert_eq!(bows.len(), 1);
    let b = &bows[0];
    // Straight to logging a session with the new bow.
    assert_eq!(location(&h), format!("/?bow={}", id_hex(b.id)));
    assert_eq!(b.name, "Hoyt");
    assert_eq!(b.params.bow_type, BowType::Compound);
    assert_eq!(
        (b.params.peak_lb, b.params.holding_lb, b.params.rig_kg),
        (60.0, 12.0, 4.0)
    );
    assert_eq!(b.last_end_size, 6);
    let (st, _, body) = send(&t.app, get("/bows", Some(&cookie))).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("Hoyt"));
    assert!(body.contains(&format!("/bows/{}", id_hex(b.id))));
}

#[tokio::test]
async fn defaults_for_blank_optional_fields() {
    let t = test_app();
    let (user, cookie) = signed_in(&t.store);
    let form = "name=R&bow_type=recurve&peak_lb=40&holding_lb=&draw_length_in=&rig_weight=&rig_unit=kg&hold_s=";
    let (st, _, body) = send(&t.app, post_form("/bows", Some(&cookie), form)).await;
    assert_eq!(st, StatusCode::SEE_OTHER, "{body}");
    let p = &t.store.bows(user).unwrap()[0].params;
    assert_eq!((p.draw_length_in, p.hold_s, p.rig_kg), (28.0, 15.0, 0.0));
}

#[tokio::test]
async fn rig_lb_converted_to_kg() {
    let t = test_app();
    let (user, cookie) = signed_in(&t.store);
    let form = COMPOUND.replace("rig_weight=4&rig_unit=kg", "rig_weight=8.8&rig_unit=lb");
    send(&t.app, post_form("/bows", Some(&cookie), &form)).await;
    let kg = t.store.bows(user).unwrap()[0].params.rig_kg;
    assert!((kg - 3.9916).abs() < 0.001, "{kg}");
}

#[tokio::test]
async fn recurve_holding_ignored() {
    let t = test_app();
    let (user, cookie) = signed_in(&t.store);
    let form = "name=R&bow_type=recurve&peak_lb=40&holding_lb=10&rig_weight=2&rig_unit=kg";
    send(&t.app, post_form("/bows", Some(&cookie), form)).await;
    let p = &t.store.bows(user).unwrap()[0].params;
    assert_eq!(p.holding_lb, 40.0);
}

#[tokio::test]
async fn invalid_bow_rerenders_with_message() {
    let t = test_app();
    let (user, cookie) = signed_in(&t.store);
    let form = COMPOUND.replace("peak_lb=60", "peak_lb=-1");
    let (st, _, body) = send(&t.app, post_form("/bows", Some(&cookie), &form)).await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(body.contains("peak weight"), "{body}");
    assert!(
        body.contains(r#"value="Hoyt""#),
        "keeps entered values: {body}"
    );
    assert!(t.store.bows(user).unwrap().is_empty());
    for bad in [
        COMPOUND.replace("peak_lb=60", "peak_lb=abc"),
        COMPOUND.replace("name=Hoyt", "name="),
        COMPOUND.replace("bow_type=compound", "bow_type=longbow"),
        COMPOUND.replace("holding_lb=12", "holding_lb="),
        format!("{COMPOUND}&x=1").replace("name=Hoyt", &format!("name={}", "x".repeat(61))),
    ] {
        let (st, _, _) = send(&t.app, post_form("/bows", Some(&cookie), &bad)).await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{bad}");
    }
    assert!(t.store.bows(user).unwrap().is_empty());
}

#[tokio::test]
async fn edit_bow() {
    let t = test_app();
    let (user, cookie) = signed_in(&t.store);
    send(&t.app, post_form("/bows", Some(&cookie), COMPOUND)).await;
    let id = id_hex(t.store.bows(user).unwrap()[0].id);
    let (st, _, body) = send(&t.app, get(&format!("/bows/{id}"), Some(&cookie))).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains(r#"value="Hoyt""#));
    assert!(body.contains("80"), "shows let-off 80 %: {body}");
    let form = COMPOUND.replace("name=Hoyt", "name=Hoyt+2");
    let (st, h, _) = send(
        &t.app,
        post_form(&format!("/bows/{id}"), Some(&cookie), &form),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(location(&h), "/bows");
    let bows = t.store.bows(user).unwrap();
    assert_eq!(bows.len(), 1);
    assert_eq!(bows[0].name, "Hoyt 2");
}

#[tokio::test]
async fn other_users_bow_is_404() {
    let t = test_app();
    let (a, a_cookie) = signed_in(&t.store);
    send(&t.app, post_form("/bows", Some(&a_cookie), COMPOUND)).await;
    let bow = t.store.bows(a).unwrap()[0].clone();
    let id = id_hex(bow.id);
    let (_, b_cookie) = signed_in(&t.store);
    let (st, _, _) = send(&t.app, get(&format!("/bows/{id}"), Some(&b_cookie))).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _, _) = send(
        &t.app,
        post_form(&format!("/bows/{id}"), Some(&b_cookie), COMPOUND),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _, _) = send(
        &t.app,
        post_form(&format!("/bows/{id}/delete"), Some(&b_cookie), ""),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert_eq!(t.store.bows(a).unwrap(), vec![bow]);
    let (st, _, _) = send(&t.app, get("/bows/not-an-id", Some(&a_cookie))).await;
    assert_eq!(st, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn delete_bow() {
    let t = test_app();
    let (user, cookie) = signed_in(&t.store);
    send(&t.app, post_form("/bows", Some(&cookie), COMPOUND)).await;
    let id = id_hex(t.store.bows(user).unwrap()[0].id);
    let (st, h, _) = send(
        &t.app,
        post_form(&format!("/bows/{id}/delete"), Some(&cookie), ""),
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(location(&h), "/bows");
    assert!(t.store.bows(user).unwrap().is_empty());
}

#[tokio::test]
async fn bows_require_login() {
    let t = test_app();
    let (st, h, _) = send(&t.app, get("/bows", None)).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(location(&h), "/signin");
}

#[tokio::test]
async fn new_bow_is_preselected_on_log_screen() {
    let t = test_app();
    let (user, cookie) = signed_in(&t.store);
    send(
        &t.app,
        post_form(
            "/bows",
            Some(&cookie),
            "name=Aaa&bow_type=recurve&peak_lb=30",
        ),
    )
    .await;
    let (_, h, _) = send(
        &t.app,
        post_form(
            "/bows",
            Some(&cookie),
            "name=Zzz&bow_type=recurve&peak_lb=40",
        ),
    )
    .await;
    let zzz = t
        .store
        .bows(user)
        .unwrap()
        .into_iter()
        .find(|b| b.name == "Zzz")
        .unwrap();
    let (st, _, body) = send(&t.app, get(location(&h), Some(&cookie))).await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        body.contains(&format!(r#"value="{}" selected"#, id_hex(zzz.id))),
        "{body}"
    );
    // An unknown or foreign bow id in the query is ignored.
    let (st, _, _) = send(
        &t.app,
        get("/?bow=00000000000000000000000000000001", Some(&cookie)),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
}
