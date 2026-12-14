mod web_common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use web_common::*;

#[tokio::test]
async fn home_redirects_to_signin_without_cookie() {
    let t = test_app();
    let (st, h, _) = send(&t.app, get("/", None)).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(location(&h), "/signin");
}

#[tokio::test]
async fn home_ok_with_login_cookie() {
    let t = test_app();
    let (_, cookie) = signed_in(&t.store);
    let (st, _, body) = send(&t.app, get("/", Some(&cookie))).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("<html"), "{body}");
}

#[tokio::test]
async fn expired_cookie_redirects() {
    let t = test_app();
    let user = t.store.create_user(0).unwrap();
    // A login whose expiry is in the past.
    let token = [9u8; 32];
    let hash = archery_journal::web::token_hash(&token);
    t.store.put_login(hash, user, 1).unwrap();
    let cookie = format!("aj_login={}", archery_journal::web::hex(&token));
    let (st, h, _) = send(&t.app, get("/", Some(&cookie))).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(location(&h), "/signin");
}

#[tokio::test]
async fn garbage_cookie_redirects() {
    let t = test_app();
    let (st, _, _) = send(&t.app, get("/", Some("aj_login=nothex; other=1"))).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn static_assets_served() {
    let t = test_app();
    let (st, h, _) = send(&t.app, get("/static/app.css", None)).await;
    assert_eq!(st, StatusCode::OK);
    assert!(h["content-type"].to_str().unwrap().starts_with("text/css"));
    let (st, h, _) = send(&t.app, get("/static/app.js", None)).await;
    assert_eq!(st, StatusCode::OK);
    assert!(
        h["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/javascript")
    );
    assert!(
        h["cache-control"]
            .to_str()
            .unwrap()
            .contains("max-age=86400")
    );
}

#[tokio::test]
async fn signin_page_renders() {
    let t = test_app();
    let (st, _, body) = send(&t.app, get("/signin", None)).await;
    assert_eq!(st, StatusCode::OK);
    assert!(body.contains("name=\"viewport\""));
    assert!(body.contains("/static/app.css"));
}

#[tokio::test]
async fn cross_origin_post_forbidden() {
    let t = test_app();
    let (_, cookie) = signed_in(&t.store);
    let req = Request::post("/signout")
        .header("origin", "https://evil.example")
        .header("cookie", &cookie)
        .body(Body::empty())
        .unwrap();
    let (st, _, _) = send(&t.app, req).await;
    assert_eq!(st, StatusCode::FORBIDDEN);
    // Still signed in.
    let (st, _, _) = send(&t.app, get("/", Some(&cookie))).await;
    assert_eq!(st, StatusCode::OK);
}

#[tokio::test]
async fn same_origin_post_allowed_and_signout_clears_login() {
    let t = test_app();
    let (_, cookie) = signed_in(&t.store);
    let (st, h, _) = send(&t.app, post_form("/signout", Some(&cookie), "")).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(location(&h), "/signin");
    assert!(h["set-cookie"].to_str().unwrap().contains("Max-Age=0"));
    let (st, _, _) = send(&t.app, get("/", Some(&cookie))).await;
    assert_eq!(st, StatusCode::SEE_OTHER);
}

#[test]
fn cookie_flags() {
    let t = test_app();
    let user = t.store.create_user(0).unwrap();
    let c = archery_journal::web::start_login(&t.store, user, false).unwrap();
    assert!(c.starts_with("aj_login="));
    assert!(c.contains("HttpOnly"));
    assert!(c.contains("SameSite=Lax"));
    assert!(c.contains("Path=/"));
    assert!(c.contains("Max-Age=7776000"));
    assert!(!c.contains("Secure"));
    let c = archery_journal::web::start_login(&t.store, user, true).unwrap();
    assert!(c.contains("; Secure"));
}

#[test]
fn secure_cookies_only_off_for_http_localhost() {
    use archery_journal::web::Config;
    assert!(
        !Config::new("http://localhost:8080", "x")
            .unwrap()
            .secure_cookies()
    );
    assert!(
        !Config::new("http://127.0.0.1:8080", "x")
            .unwrap()
            .secure_cookies()
    );
    assert!(
        Config::new("https://aj.example.org", "x")
            .unwrap()
            .secure_cookies()
    );
    assert!(
        Config::new("http://aj.example.org", "x").is_err(),
        "plain http only for localhost"
    );
}

#[tokio::test]
async fn signed_in_pages_show_tab_bar_with_current_tab() {
    let t = test_app();
    let (_, cookie) = signed_in(&t.store);
    for (path, current) in [
        ("/", "/"),
        ("/sessions", "/sessions"),
        ("/bows", "/bows"),
        ("/account", "/account"),
    ] {
        let (st, _, body) = send(&t.app, get(path, Some(&cookie))).await;
        assert_eq!(st, StatusCode::OK, "{path}");
        assert!(!body.contains("<details"), "no hidden menu on {path}");
        for link in ["/", "/sessions", "/bows", "/account"] {
            assert!(
                body.contains(&format!(r#"href="{link}""#)),
                "{path} links to {link}"
            );
        }
        assert!(
            body.contains(&format!(r#"href="{current}" aria-current="page""#)),
            "{path}: {body}"
        );
    }
}

#[tokio::test]
async fn signed_out_pages_have_no_tab_bar() {
    let t = test_app();
    let (_, _, body) = send(&t.app, get("/signin", None)).await;
    assert!(!body.contains(r#"href="/sessions""#));
}
