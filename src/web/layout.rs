//! Page layout.

use maud::{DOCTYPE, Html, html};

/// Which tab of the signed-in tab bar is current; `None` hides the bar.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Nav {
    None,
    Log,
    Sessions,
    Bows,
    Account,
}

const TABS: [(Nav, &str, &str); 4] = [
    (Nav::Log, "/", "Log"),
    (Nav::Sessions, "/sessions", "Sessions"),
    (Nav::Bows, "/bows", "Bows"),
    (Nav::Account, "/account", "Account"),
];

/// Full HTML page with the tab bar when signed in.
pub fn page(title: &str, nav: Nav, body: Html) -> Html {
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover";
                title { (title) " · Archery Journal" }
                link rel="stylesheet" href="/static/app.css";
                script src="/static/app.js" defer {}
            }
            body {
                @if nav != Nav::None {
                    nav.tabs aria-label="Main" {
                        @for (tab, href, label) in TABS {
                            @if tab == nav {
                                a href=(href) aria-current="page" { (label) }
                            } @else {
                                a href=(href) { (label) }
                            }
                        }
                    }
                }
                main { (body) }
            }
        }
    }
}
