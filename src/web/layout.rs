//! Page layout.

use maud::{DOCTYPE, Html, html};

/// Full HTML page. `nav` shows the signed-in menu.
pub fn page(title: &str, nav: bool, body: Html) -> Html {
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                title { (title) " · Archery Journal" }
                link rel="stylesheet" href="/static/app.css";
                script src="/static/app.js" defer {}
            }
            body {
                header {
                    a.brand href="/" { "Archery Journal" }
                    @if nav {
                        details.menu {
                            summary aria-label="Menu" { "☰" }
                            nav {
                                a href="/" { "Log session" }
                                a href="/sessions" { "Sessions" }
                                a href="/bows" { "Bows" }
                                a href="/account" { "Account" }
                                form method="post" action="/signout" {
                                    button type="submit" { "Sign out" }
                                }
                            }
                        }
                    }
                }
                main { (body) }
            }
        }
    }
}
