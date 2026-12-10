//! Port of `desktopVELA/src/views/VaultBrowser.tsx` — searchable/filterable
//! item list + vault health panel. Calls the real (read-only)
//! `vela_desktop_core::commands::vault::{get_items, get_vault_health}` — the
//! same in-memory vault this process unlocked via BiometricGate.
//!
//! Alphabetical "A / B / C" section headers are ported via gpui's
//! variable-height `list` (not `uniform_list`, which requires uniform row
//! height) — header rows are shorter than item rows, matching the original's
//! `rows` grouping in `VaultBrowser.tsx`.
//!
//! Real favicon fetching (`vela_desktop_core::favicon::fetch_favicon`, same
//! DuckDuckGo-then-direct-site-then-HTML-discovery chain the shipped app
//! uses, SSRF-guarded) is wired per-row via the shared `crate::favicon_ui`
//! helper (also used by `ItemDetail`'s header icon) with an in-memory cache
//! — matches the original's `FaviconIcon.tsx` behavior (fallback to the
//! type icon until/unless a real favicon loads).
//!
//! Row copy (password → card number → username → secure-note content
//! priority, matching the original's `handleCopy`) and open-URL (native
//! `open`/xdg-open, matching `handleOpenUrl`) are both real and wired — neither
//! mutates the vault, so both are safe to fully port unlike the write-path
//! actions elsewhere.

use std::sync::Arc;

use gpui::{
    div, list, prelude::*, px, Context, EventEmitter, IntoElement, ListAlignment, ListState,
    MouseButton, Render, SharedString, Window,
};
use crate::gpui_elements::editable_text::{text_input, EditableTextState, StringStorage};

use vela_desktop_core::commands::vault::{get_items_arc, get_vault_health, VaultHealth};
use vela_desktop_core::vault::{ItemType, VaultItem};
use vela_desktop_core::AppState;

use crate::animation;
use crate::background::GuardedSpawn;
use crate::favicon_ui::{self, FaviconCache};
use crate::fonts;
use crate::i18n::{t as tr, tf, Key};
use crate::icon::icon;
use crate::theme::Palette;
use crate::views::add_item_modal::{AddItemModal, AddItemModalEvent};
use crate::views::organization_panel::OrganizationPanel;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Filter {
    All,
    Login,
    CreditCard,
    SecureNote,
    Passkey,
    Identity,
}

impl Filter {
    const ALL: [Filter; 6] = [
        Filter::All,
        Filter::Login,
        Filter::CreditCard,
        Filter::SecureNote,
        Filter::Passkey,
        Filter::Identity,
    ];

    /// Stable English id used for element ids.
    fn label(self) -> &'static str {
        match self {
            Filter::All => "All",
            Filter::Login => "Logins",
            Filter::CreditCard => "Cards",
            Filter::SecureNote => "Secure Notes",
            Filter::Passkey => "Passkeys",
            Filter::Identity => "Identities",
        }
    }

    fn key(self) -> Key {
        match self {
            Filter::All => Key::FilterAll,
            Filter::Login => Key::FilterLogins,
            Filter::CreditCard => Key::FilterCards,
            Filter::SecureNote => Key::FilterSecureNotes,
            Filter::Passkey => Key::FilterPasskeys,
            Filter::Identity => Key::FilterIdentities,
        }
    }

    fn display(self) -> &'static str {
        tr(self.key())
    }

    fn matches(self, item_type: ItemType) -> bool {
        match self {
            Filter::All => true,
            Filter::Login => item_type == ItemType::Login,
            Filter::CreditCard => item_type == ItemType::CreditCard,
            Filter::SecureNote => item_type == ItemType::SecureNote,
            Filter::Passkey => item_type == ItemType::Passkey,
            Filter::Identity => item_type == ItemType::Identity,
        }
    }
}

/// Matches the original's `getIcon(item.item_type)`.
fn type_icon_name(item_type: ItemType) -> &'static str {
    match item_type {
        ItemType::Login => "key",
        ItemType::CreditCard => "credit_card",
        ItemType::SecureNote => "note",
        ItemType::Passkey => "passkey",
        _ => "shield",
    }
}

pub enum VaultBrowserEvent {
    ItemSelected(String),
    NavigateToBreachMonitor,
}
impl EventEmitter<VaultBrowserEvent> for VaultBrowser {}

/// One virtualized row: either an "A / B / C" section header or an item.
/// Matches the original's `Row` union in `VaultBrowser.tsx`. Items are
/// stored as an index into the view's shared `items` snapshot rather than a
/// boxed clone: the enum lives long-term in the rows cache (`Arc<Vec<Row>>`),
/// and boxing a full `VaultItem` (plaintext password included) made every
/// cached row ~280 bytes on top of paying a deep clone per item per rebuild.
enum Row {
    Header(SharedString),
    Item(usize),
}

/// Which field the copy icon will take, decided at render time (see the
/// priority in `item_row`). The plaintext itself is only materialized when
/// the icon is actually clicked.
#[derive(Clone, Copy)]
enum CopySource {
    Password,
    CardNumber,
    Username,
    /// A secure note has no username/password/card field, so without this the
    /// row's copy icon always toasted "Nothing to copy".
    SecureNote,
}

/// Resolves a row's copy payload from the live items snapshot. Returns
/// `None` for "nothing to copy" — including the case where the item was
/// deleted between render and click, which toasts instead of copying a
/// stale secret.
fn resolve_copy_value(
    items: &[VaultItem],
    id: &str,
    source: Option<CopySource>,
) -> Option<(&'static str, String)> {
    let item = items.iter().find(|item| item.id() == id)?;
    match (source, item) {
        (Some(CopySource::Password), _) => item
            .password()
            .map(|pass| (tr(Key::LabelPassword), pass.to_string())),
        (Some(CopySource::CardNumber), VaultItem::CreditCard { number, .. })
            if !number.is_empty() =>
        {
            Some((tr(Key::LabelCardNumber), number.clone()))
        }
        (Some(CopySource::Username), _) => item
            .username()
            .map(|user| (tr(Key::FieldUsername), user.to_string())),
        (Some(CopySource::SecureNote), VaultItem::SecureNote { content, .. })
            if !content.is_empty() =>
        {
            Some((tr(Key::SecureNote), content.clone()))
        }
        _ => None,
    }
}

/// Cache key for the derived row set: the dataset version + filter +
/// (lowercased) search query. These are the only inputs `refresh_rows` reads,
/// so a hit means nothing about the visible list could have changed and the
/// expensive part (lowercasing, sorting and cloning every item) is skipped.
#[derive(PartialEq, Eq)]
struct RowsKey {
    organization_revision: u64,
    version: u64,
    filter: Filter,
    query: String,
}

pub struct VaultBrowser {
    organization_panel: gpui::Entity<crate::views::organization_panel::OrganizationPanel>,
    _organization_subscription: gpui::Subscription,
    app_state: Arc<AppState>,
    /// Shared with the render closure so cached rows can reference entries
    /// by index instead of cloning every visible item on each rebuild.
    items: Arc<Vec<VaultItem>>,
    /// Bumped every time `items` is replaced, so `refresh_rows` can tell a
    /// same-filter/same-query re-render from an actual dataset change.
    items_version: u64,
    health: Option<VaultHealth>,
    error: Option<SharedString>,
    filter: Filter,
    search_state: gpui::Entity<EditableTextState>,
    add_item_modal: Option<gpui::Entity<AddItemModal>>,
    _add_item_subscription: Option<gpui::Subscription>,
    list_state: ListState,
    /// Cache for the derived row set. `render` runs on every keystroke, hover
    /// animation frame and reload; before this cache it re-lowercased,
    /// re-sorted and re-cloned the whole vault each time (see `refresh_rows`).
    rows_key: Option<RowsKey>,
    cached_rows: Arc<Vec<Row>>,
    /// Per-`Filter::ALL` item counts for the filter chips, derived in the same
    /// pass as `cached_rows` (was four independent scans per render).
    cached_type_counts: [usize; 6],
    favicon_cache: FaviconCache,
}

impl VaultBrowser {
    pub fn new(
        app_state: Arc<AppState>,
        organization_panel: gpui::Entity<OrganizationPanel>,
        cx: &mut Context<Self>,
    ) -> Self {
        cx.observe_global::<crate::theme::ActiveTheme>(|_, cx| cx.notify())
            .detach();
        cx.observe_global::<crate::i18n::ActiveLanguage>(|_, cx| cx.notify())
            .detach();
        let search_state = cx.new(|cx| EditableTextState::new(StringStorage::default(), cx));

        // Reload whenever items changed underneath us — an autofill save from
        // the browser extension is the main source (see `host.rs`), and the
        // Tauri build refreshes on its `vault-items-changed` event for exactly
        // the same reason.
        cx.observe_global::<crate::host::VaultItemsVersion>(|this: &mut Self, cx| {
            this.reload(cx);
        })
        .detach();

        Self::spawn_reload(app_state.clone(), cx);

        let subscription = cx.subscribe(&organization_panel, |this, _, event, cx| {
            this.rows_key = None;
            if matches!(
                event,
                crate::views::organization_panel::OrganizationPanelEvent::Changed
            ) {
                this.reload(cx);
            }
            cx.notify();
        });
        Self {
            organization_panel,
            _organization_subscription: subscription,
            app_state,
            items: Arc::new(Vec::new()),
            items_version: 0,
            health: None,
            error: None,
            filter: Filter::All,
            search_state,
            add_item_modal: None,
            _add_item_subscription: None,
            list_state: ListState::new(2, ListAlignment::Top, px(400.)),
            rows_key: None,
            cached_rows: Arc::new(Vec::new()),
            cached_type_counts: [0; 6],
            favicon_cache: favicon_ui::new_cache(),
        }
    }

    fn reload(&mut self, cx: &mut Context<Self>) {
        Self::spawn_reload(self.app_state.clone(), cx);
    }

    /// Re-reads items + health from the already-unlocked vault. Both are
    /// in-memory reads over decrypted state (no network), but `get_vault_health`
    /// walks every item scoring passwords, so it stays on the background pool.
    ///
    /// Takes `app_state` rather than `&mut self` so `new` can kick off the
    /// first load before a `Self` exists to borrow.
    fn spawn_reload(app_state: Arc<AppState>, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            let (items, health) = cx
                .background_spawn_guarded("load vault items", async move {
                    (get_items_arc(&app_state), get_vault_health(&app_state))
                })
                .await
                .unwrap_or_else(|| {
                    (
                        Err(tr(Key::ErrorLoadVault).to_string()),
                        Err(tr(Key::ErrorLoadVault).to_string()),
                    )
                });
            this.update(cx, |this, cx| {
                match items {
                    Ok(items) => {
                        this.items = items;
                        this.items_version = this.items_version.wrapping_add(1);
                        this.error = None;
                    }
                    Err(e) => this.error = Some(crate::core_messages::localize(&e).into()),
                }
                this.health = health.ok();
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    pub fn open_add_item_modal(&mut self, cx: &mut Context<Self>) {
        let modal = cx.new({
            let app_state = self.app_state.clone();
            let rich = self.organization_panel.read(cx).new_item_organization();
            move |cx| AddItemModal::new_in_collection(app_state, rich, cx)
        });
        let subscription = cx.subscribe(&modal, |this, _modal, event, cx| match event {
            AddItemModalEvent::Close => {
                this.add_item_modal = None;
                this._add_item_subscription = None;
                cx.notify();
            }
            AddItemModalEvent::Created | AddItemModalEvent::Updated => {
                this.add_item_modal = None;
                this._add_item_subscription = None;
                this.reload_items(cx);
                cx.notify();
            }
        });
        self.add_item_modal = Some(modal);
        self._add_item_subscription = Some(subscription);
        cx.notify();
    }

    fn reload_items(&self, cx: &mut Context<Self>) {
        let app_state = self.app_state.clone();
        cx.spawn(async move |this, cx| {
            let (items, health) = cx
                .background_spawn_guarded("load vault items", async move {
                    (get_items_arc(&app_state), get_vault_health(&app_state))
                })
                .await
                .unwrap_or_else(|| {
                    (
                        Err(tr(Key::ErrorLoadVault).to_string()),
                        Err(tr(Key::ErrorLoadVault).to_string()),
                    )
                });
            this.update(cx, |this, cx| {
                match items {
                    Ok(items) => {
                        this.items = items;
                        this.items_version = this.items_version.wrapping_add(1);
                    }
                    Err(e) => this.error = Some(crate::core_messages::localize(&e).into()),
                }
                this.health = health.ok();
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Derives the filter/search row set, the "A / B / C" header grouping and
    /// the filter-chip counts, cached by [`RowsKey`]. `render` runs on every
    /// keystroke, hover frame and reload; before this cache it re-lowercased
    /// and re-sorted (with a per-comparison allocation) and re-cloned every
    /// vault item on each of those frames. The heavy part only depends on
    /// `items`, `filter` and the query, so a key hit is a no-op. Rows keep
    /// indices into `items`, so even a rebuild only allocates one
    /// `(lowercased name, index)` pair per match — never a clone of the item
    /// itself.
    ///
    /// Returns whether the row set changed (used to reset the virtualized
    /// list — the same stale-layout fix the old `last_rows_signature` did, but
    /// computed from the actual inputs instead of by rebuilding the rows).
    fn refresh_rows(&mut self, cx: &Context<Self>) -> bool {
        let query = self.search_state.read(cx).as_str().to_lowercase();
        let key = RowsKey {
            organization_revision: self.organization_panel.read(cx).revision,
            version: self.items_version,
            filter: self.filter,
            query: query.clone(),
        };
        if self.rows_key.as_ref() == Some(&key) {
            return false;
        }

        // Lowercase each candidate's name exactly once — it drives the query
        // match, the sort, and the section letter — and only touch username
        // /url when the query isn't empty (matching the original's early-out).
        let org = self.app_state.vault.read().organization.clone();
        let mut matched: Vec<(String, usize)> = self
            .items
            .iter()
            .enumerate()
            .filter(|(_, item)| {
                self.filter.matches(item.item_type())
                    && self.organization_panel.read(cx).matches(item, &org)
            })
            .filter_map(|(ix, item)| {
                let lower_name = item.name().to_lowercase();
                let hits = query.is_empty()
                    || lower_name.contains(&query)
                    || item
                        .username()
                        .map(|u| u.to_lowercase().contains(&query))
                        .unwrap_or(false)
                    || item
                        .url()
                        .map(|u| u.to_lowercase().contains(&query))
                        .unwrap_or(false);
                hits.then_some((lower_name, ix))
            })
            .collect();
        matched.sort_by(|a, b| a.0.cmp(&b.0));

        // Matches the original's `rows` `useMemo`: one header per distinct
        // leading letter (uppercased first character of the trimmed name, `#`
        // for an empty name), groups already sorted by name here.
        let mut rows = Vec::with_capacity(matched.len() * 2);
        let mut current_letter: Option<char> = None;
        for (_lower_name, ix) in matched {
            let item = &self.items[ix];
            // Group by the *original* name's first char (like the original),
            // not the lowercased one — `to_ascii_uppercase` leaves non-ASCII
            // chars untouched, so a lowercased 'ä' would group differently
            // than the original's 'Ä'.
            let letter = item
                .name()
                .trim()
                .chars()
                .next()
                .map(|c| c.to_ascii_uppercase())
                .unwrap_or('#');
            if current_letter != Some(letter) {
                rows.push(Row::Header(letter.to_string().into()));
                current_letter = Some(letter);
            }
            rows.push(Row::Item(ix));
        }

        // Type counts describe the current folder or tag, independent of the type tab.
        let mut counts = [0usize; 6];
        for item in self
            .items
            .iter()
            .filter(|item| self.organization_panel.read(cx).matches(item, &org))
        {
            for (i, f) in Filter::ALL.iter().enumerate() {
                if f.matches(item.item_type()) {
                    counts[i] += 1;
                }
            }
        }

        self.cached_rows = Arc::new(rows);
        self.cached_type_counts = counts;
        self.rows_key = Some(key);
        true
    }

    fn type_count(&self, filter: Filter) -> usize {
        let index = Filter::ALL
            .iter()
            .position(|&f| f == filter)
            .expect("filter is in ALL");
        self.cached_type_counts[index]
    }
}

impl VaultBrowser {
    fn controls(
        &mut self,
        compact: bool,
        collections_compact: bool,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let palette = crate::theme::current_palette(cx);
        div()
            .flex()
            .flex_col()
            .gap_4()
            .pb_4()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_3()
                    .when(compact, |el| el.flex_col().items_start())
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_2()
                            .min_w_0()
                            .flex_1()
                            .when(compact, |el| el.w_full().flex_none())
                            .child(self.organization_panel.read(cx).location_header(&palette))
                            .when_some(
                                OrganizationPanel::scope_control(&self.organization_panel, cx),
                                |el, control| el.child(control),
                            ),
                    )
                    .when(collections_compact, |el| {
                        el.child(self.organization_panel.clone())
                    }),
            )
            .when(
                !self.organization_panel.read(cx).selected.is_empty(),
                |el| {
                    el.child(OrganizationPanel::selection_bar(
                        &self.organization_panel,
                        cx,
                    ))
                },
            )
            .child(
                div()
                    .flex()
                    .flex_shrink_0()
                    .when(compact, |el| el.flex_col().items_stretch())
                    .when(!compact, |el| el.items_center())
                    .gap_4()
                    .child(
                        div()
                            .relative()
                            .min_w_0()
                            .when(!compact, |el| el.flex_1())
                            .child(
                                // `top_1_2()` alone (top: 50%) doesn't center
                                // an absolutely-positioned element — gpui has
                                // no transform/translate primitive to shift
                                // it back up by half its own height the way
                                // `-translate-y-1/2` does. Spanning the full
                                // parent height and flex-centering is the
                                // real fix (same issue found in
                                // BiometricGate's password-visibility icon).
                                div()
                                    .absolute()
                                    .left_3()
                                    .top_0()
                                    .bottom_0()
                                    .flex()
                                    .items_center()
                                    .child(icon("search", px(18.), palette.outline_variant)),
                            )
                            .child(
                                text_input("vault-search")
                                    .state(self.search_state.downgrade())
                                    .placeholder(tr(Key::SearchVault))
                                    .caret_blink_interval_500ms()
                                    .bg(palette.surface_container_lowest)
                                    .text_color(palette.on_surface)
                                    .rounded_xl()
                                    .py_3()
                                    .pl(px(44.))
                                    .pr_4()
                                    .w_full()
                                    .min_h_auto()
                                    .whitespace_nowrap()
                                    .overflow_x_scroll(),
                            ),
                    )
                    .child(
                        div()
                            .id("add-item")
                            .flex()
                            .items_center()
                            .gap_2()
                            .px_5()
                            .py_3()
                            .rounded_xl()
                            .bg(palette.primary)
                            .text_color(palette.on_primary)
                            .cursor_pointer()
                            .child(icon("add", px(18.), palette.on_primary))
                            .child(
                                div()
                                    .font_weight(gpui::FontWeight::BOLD)
                                    .child(tr(Key::SidebarAddItem)),
                            )
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _, _, cx| {
                                    this.open_add_item_modal(cx);
                                }),
                            ),
                    ),
            )
            .child(div().flex().flex_wrap().gap_3().flex_shrink_0().children(
                Filter::ALL.iter().map(|&filter| {
                    let active = filter == self.filter;
                    let count = self.type_count(filter);
                    let text_color = if active {
                        palette.primary
                    } else {
                        palette.on_surface_variant
                    };
                    let chip_bg = if active {
                        gpui::Hsla {
                            a: 0.1,
                            ..palette.primary
                        }
                    } else {
                        palette.surface_container_highest
                    };
                    div()
                        .id(SharedString::from(format!("filter-{}", filter.label())))
                        .flex()
                        .items_center()
                        .gap_2()
                        .pb_2()
                        .border_b_2()
                        .border_color(if active {
                            palette.primary
                        } else {
                            gpui::transparent_black()
                        })
                        .text_sm()
                        .font_weight(gpui::FontWeight::MEDIUM)
                        .text_color(text_color)
                        .cursor_pointer()
                        .child(filter.display())
                        .child(
                            div()
                                .px_2()
                                .py(px(1.))
                                .rounded_md()
                                .text_xs()
                                .bg(chip_bg)
                                .child(count.to_string()),
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _, _, cx| {
                                this.filter = filter;
                                cx.notify();
                            }),
                        )
                }),
            ))
            .when_some(self.error.clone(), |el, error| {
                el.child(div().text_sm().text_color(palette.error).child(error))
            })
    }
}

impl Render for VaultBrowser {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let palette = crate::theme::current_palette(cx);
        let compact = crate::layout::compact(window.viewport_size().width.into());
        let collections_compact =
            window.viewport_size().width < px(crate::layout::SIDEBAR_BREAKPOINT);
        let rows_changed = self.refresh_rows(cx);
        let rows = self.cached_rows.clone();
        let empty = rows.is_empty();
        let show_health = self.organization_panel.read(cx).is_all_items();
        if rows_changed {
            // Keep search and selection actions visible while the items scroll.
            self.list_state
                .reset(rows.len() + usize::from(show_health || empty));
        }
        let weak_view = cx.weak_entity();
        let favicon_cache = self.favicon_cache.clone();
        let row_items = Arc::clone(&self.items);

        // Keep the modal outside the scrolling content so its backdrop covers
        // the viewport and blocks wheel input to the list behind it.
        div()
            .relative()
            .size_full()
            .bg(palette.surface)
            .font_family(fonts::LABEL)
            .p_4()
            .flex()
            .when(collections_compact, |el| el.flex_col())
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .min_h_0()
                    .flex()
                    .flex_col()
                    .child(self.controls(compact, collections_compact, cx))
                    .child(
                        div().flex_1().min_h_0().child(
                            list(self.list_state.clone(), move |ix, window, app| {
                                if ix == rows.len() {
                                    if empty {
                                        return weak_view
                                            .update(app, |_, _| {
                                                div()
                                                    .flex()
                                                    .flex_col()
                                                    .items_center()
                                                    .justify_center()
                                                    .gap_3()
                                                    .py_12()
                                                    .child(icon(
                                                        "folder_open",
                                                        px(36.),
                                                        palette.outline,
                                                    ))
                                                    .child(
                                                        div()
                                                            .font_family(fonts::HEADLINE)
                                                            .text_lg()
                                                            .text_color(palette.on_surface)
                                                            .child(tr(Key::NoItemsHere)),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_sm()
                                                            .text_color(palette.on_surface_variant)
                                                            .child(tr(Key::NoItemsHint)),
                                                    )
                                                    .into_any_element()
                                            })
                                            .unwrap_or_else(|_| div().into_any_element());
                                    }
                                    return weak_view
                                        .update(app, |this, cx| {
                                            div()
                                                .flex()
                                                .when(compact, |el| el.flex_col())
                                                .gap_4()
                                                .pt_6()
                                                .child(
                                                    div()
                                                        .min_w_0()
                                                        .when(!compact, |el| el.flex_1())
                                                        .child(health_panel(
                                                            &palette,
                                                            this.health.as_ref(),
                                                        )),
                                                )
                                                .child(
                                                    div()
                                                        .when(!compact, |el| el.w(px(260.)))
                                                        .child(dark_web_monitor_card(
                                                            &palette, window, cx,
                                                        )),
                                                )
                                                .into_any_element()
                                        })
                                        .unwrap_or_else(|_| div().into_any_element());
                                }
                                match &rows[ix] {
                                    Row::Header(letter) => {
                                        header_row(&palette, letter).into_any_element()
                                    }
                                    Row::Item(item_ix) => div()
                                        .pb_3()
                                        .child(item_row(
                                            &palette,
                                            &row_items[*item_ix],
                                            &favicon_cache,
                                            weak_view.clone(),
                                            window,
                                            app,
                                        ))
                                        .into_any_element(),
                                }
                            })
                            .size_full(),
                        ),
                    ),
            )
            .when_some(self.add_item_modal.clone(), |el, modal| el.child(modal))
    }
}

/// Matches the original's header row exactly: big outline-tinted letter +
/// a thin divider line filling the rest of the row's width.
fn header_row(palette: &Palette, letter: &SharedString) -> impl IntoElement {
    div()
        .flex()
        .items_center()
        .gap_4()
        .mb_4()
        .pt_4()
        .child(
            div()
                .font_family(fonts::HEADLINE)
                .font_weight(gpui::FontWeight::BOLD)
                .text_2xl()
                .text_color(gpui::Hsla {
                    a: 0.3,
                    ..palette.outline_variant
                })
                .child(letter.clone()),
        )
        .child(div().flex_1().h(px(1.)).bg(gpui::Hsla {
            a: 0.1,
            ..palette.outline_variant
        }))
}

fn item_row(
    palette: &Palette,
    item: &VaultItem,
    favicon_cache: &FaviconCache,
    weak_view: gpui::WeakEntity<VaultBrowser>,
    window: &mut Window,
    app: &mut gpui::App,
) -> impl IntoElement {
    let select_id = item.id().to_string();
    let selectable = !item.is_received_share()
        && weak_view
            .update(app, |this, _| {
                this.app_state.vault.read().schema_version == Some(2)
            })
            .unwrap_or(false);
    let selected = weak_view
        .update(app, |this, cx| {
            this.organization_panel
                .read(cx)
                .selected
                .contains(&select_id)
        })
        .unwrap_or(false);
    let selection_view = weak_view.clone();
    let selection = div()
        .id(SharedString::from(format!("select-{select_id}")))
        .p_2()
        .cursor_pointer()
        .when(selectable, |el| {
            el.child(icon(
                if selected {
                    "check_box"
                } else {
                    "check_box_outline_blank"
                },
                px(18.),
                if selected {
                    palette.primary
                } else {
                    palette.outline
                },
            ))
        })
        .on_mouse_down(MouseButton::Left, move |_, _, cx| {
            cx.stop_propagation();
            if selectable {
                selection_view
                    .update(cx, |this, cx| {
                        this.organization_panel
                            .update(cx, |panel, cx| panel.toggle(select_id.clone(), cx));
                        cx.notify();
                    })
                    .ok();
            }
        });
    let subtitle: SharedString = match item {
        VaultItem::CreditCard { number, .. } => tf(
            Key::EndingIn,
            &[("last", &number[number.len().saturating_sub(4)..])],
        )
        .into(),
        VaultItem::Passkey {
            rp_id, user_name, ..
        } => format!("{user_name} · {rp_id}").into(),
        _ => item
            .username()
            .or(item.url())
            .map(|s| s.to_string())
            .unwrap_or_else(|| "••••••••".to_string())
            .into(),
    };
    let trailing: SharedString = match item {
        VaultItem::CreditCard { exp, .. } => tf(Key::ExpPrefix, &[("exp", exp)]).into(),
        VaultItem::Passkey { .. } => tr(Key::PasskeyLower).into(),
        _ => "••••••••••••".into(),
    };
    let name: SharedString = item.name().to_string().into();
    let id = item.id().to_string();
    let icon_name = type_icon_name(item.item_type());
    let shared = item.shared();
    let is_received = item.is_received_share();
    // Matches the original's `handleCopy` priority: password, then card
    // number, then username, then a secure note's content, else nothing to
    // copy. Only the *which field* decision happens at render time; the value
    // itself is resolved from live vault state when the icon is clicked, so no
    // rendered row keeps its own plaintext copy alive.
    let copy_source = if item.password().is_some() {
        Some(CopySource::Password)
    } else if matches!(item, VaultItem::CreditCard { number, .. } if !number.is_empty()) {
        Some(CopySource::CardNumber)
    } else if item.username().is_some() {
        Some(CopySource::Username)
    } else if matches!(item, VaultItem::SecureNote { content, .. } if !content.is_empty()) {
        Some(CopySource::SecureNote)
    } else {
        None
    };
    let copy_id = id.clone();
    let copy_weak_view = weak_view.clone();
    let open_url: Option<String> = item.url().filter(|u| !u.is_empty()).map(|u| u.to_string());

    let hover_t = animation::hover_transition(format!("item-{id}"), window, app);
    let t = *hover_t.evaluate(window, app);
    let bg = if selected {
        gpui::Hsla {
            a: 0.08,
            ..palette.primary
        }
    } else {
        animation::lerp_hsla(palette.surface_container_low, palette.surface_container, t)
    };

    // Matches the original's `FaviconIcon`: only Login items with a
    // non-empty URL ever attempt a real favicon; everything else always
    // shows the type-icon fallback. Passkeys join the favicon path via
    // their RP ID — a bare registrable domain, which the fetcher
    // normalizes to https:// just like a login URL.
    let icon_box = match item {
        VaultItem::Login { url, .. } if !url.is_empty() => {
            let weak_view = weak_view.clone();
            favicon_ui::favicon_or_fallback(
                palette,
                url,
                icon_name,
                px(48.),
                favicon_cache,
                app,
                move |cx| {
                    weak_view.update(cx, |_, cx| cx.notify()).ok();
                },
            )
        }
        VaultItem::Passkey { rp_id, .. } if !rp_id.is_empty() => {
            let weak_view = weak_view.clone();
            favicon_ui::favicon_or_fallback(
                palette,
                rp_id,
                icon_name,
                px(48.),
                favicon_cache,
                app,
                move |cx| {
                    weak_view.update(cx, |_, cx| cx.notify()).ok();
                },
            )
        }
        _ => favicon_ui::fallback_icon_box(palette, icon_name, px(48.)).into_any_element(),
    };

    div()
        .id(SharedString::from(format!("item-{id}")))
        .w_full()
        .p_3()
        .flex()
        .items_center()
        .justify_between()
        .gap_4()
        .rounded_xl()
        .border_1()
        .border_color(if selected {
            gpui::Hsla {
                a: 0.35,
                ..palette.primary
            }
        } else {
            gpui::transparent_black()
        })
        .bg(bg)
        .cursor_pointer()
        .on_hover(move |is_hovered, _, cx| {
            hover_t.update(cx, |v, cx| {
                *v = *is_hovered as u8 as f32;
                cx.notify();
            });
        })
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .flex_1()
                .min_w(px(0.))
                .child(selection)
                .child(div().flex_shrink_0().child(icon_box))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_w(px(0.))
                        .child(
                            div()
                                .font_family(fonts::BODY)
                                .font_weight(gpui::FontWeight::BOLD)
                                .text_color(palette.on_surface)
                                .text_ellipsis()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .child(name),
                        )
                        .child(
                            div()
                                .font_family(fonts::MONO)
                                .text_xs()
                                .text_color(gpui::Hsla {
                                    a: 0.6,
                                    ..palette.on_surface_variant
                                })
                                .text_ellipsis()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .child(subtitle),
                        ),
                ),
        )
        .child(
            div()
                .flex_shrink_0()
                .flex()
                .items_center()
                .gap_2()
                .when(shared, |el| {
                    el.child(shared_badge(
                        palette,
                        is_received,
                        crate::layout::compact(window.viewport_size().width.into()),
                    ))
                })
                .when(window.viewport_size().width >= px(1280.), |el| {
                    el.child(
                        fonts::tracked_text(&trailing, px(12.), -0.05)
                            .font_family(fonts::MONO)
                            .text_xs()
                            .text_color(palette.outline_variant),
                    )
                })
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_1()
                        .child(
                            div()
                                .id(SharedString::from(format!("copy-{id}")))
                                .cursor_pointer()
                                .child(icon("content_copy", px(16.), palette.primary))
                                .on_mouse_down(MouseButton::Left, move |_, _, cx| {
                                    // Row-level `on_mouse_down` below would
                                    // otherwise also fire and navigate to
                                    // ItemDetail — stop it here, same as the
                                    // original's `e.stopPropagation()`.
                                    cx.stop_propagation();
                                    let copied = copy_weak_view.update(cx, |this, cx| {
                                        resolve_copy_value(&this.items, &copy_id, copy_source)
                                            .map(|(label, value)| {
                                                crate::clipboard::copy(cx, label, &value)
                                            })
                                            .is_some()
                                    });
                                    if !copied.unwrap_or(false) {
                                        // Matches the original's
                                        // `showToast('Nothing to copy', 'info')`.
                                        crate::toast::show(
                                            cx,
                                            tr(Key::NothingToCopy),
                                            crate::toast::ToastKind::Info,
                                        );
                                    }
                                }),
                        )
                        .when_some(open_url.clone(), |el, url| {
                            el.child(
                                div()
                                    .id(SharedString::from(format!("open-url-{id}")))
                                    .cursor_pointer()
                                    .child(icon("open_in_new", px(16.), palette.on_surface_variant))
                                    .on_mouse_down(MouseButton::Left, move |_, _, cx| {
                                        cx.stop_propagation();
                                        if let Err(e) = open::that(&url) {
                                            tracing::warn!("Failed to open {url}: {e}");
                                        }
                                    }),
                            )
                        }),
                ),
        )
        .on_mouse_down(MouseButton::Left, move |_, _window, cx| {
            weak_view
                .update(cx, |_this, cx| {
                    cx.emit(VaultBrowserEvent::ItemSelected(id.clone()));
                })
                .ok();
        })
}

fn shared_badge(palette: &Palette, is_received: bool, compact: bool) -> impl IntoElement {
    let (icon_name, label, bg, text) = if is_received {
        (
            "download",
            tr(Key::ShareReceived),
            palette.surface_container_highest,
            palette.secondary,
        )
    } else {
        (
            "share",
            tr(Key::Shared),
            gpui::Hsla {
                a: 0.1,
                ..palette.primary
            },
            palette.primary,
        )
    };
    div()
        .flex()
        .items_center()
        .gap_1()
        .px_2()
        .py(px(1.))
        .rounded_md()
        .bg(bg)
        .text_color(text)
        .text_xs()
        .font_weight(gpui::FontWeight::BOLD)
        .child(icon(icon_name, px(10.), text))
        .when(!compact, |el| {
            el.child(fonts::tracked_text(label, px(10.), 0.1).text_size(px(10.)))
        })
}

fn health_panel(palette: &Palette, health: Option<&VaultHealth>) -> impl IntoElement {
    let status: SharedString = health
        .map(|h| crate::core_messages::localize(&h.status))
        .unwrap_or_else(|| tr(Key::HealthLoading).to_string())
        .into();
    let score = health.map(|h| h.health_score.round() as i64).unwrap_or(0);
    let weak = health.map(|h| h.weak_passwords).unwrap_or(0);
    let reused = health.map(|h| h.reused_passwords).unwrap_or(0);

    // Matches the original's score-threshold color ramp exactly.
    let score_color = if score >= 90 {
        palette.primary
    } else if score >= 70 {
        gpui::rgb(0x4ade80).into()
    } else if score >= 50 {
        gpui::rgb(0xfbbf24).into()
    } else {
        gpui::rgb(0xf87171).into()
    };

    div()
        .p_6()
        .rounded_2xl()
        .bg(palette.surface_container)
        .flex()
        .flex_col()
        .gap_4()
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .font_family(fonts::HEADLINE)
                        .text_xl()
                        .font_weight(gpui::FontWeight::BOLD)
                        .text_color(palette.on_surface)
                        .child(tr(Key::VaultHealthTitle)),
                )
                .child(
                    div()
                        .px_3()
                        .py_1()
                        .rounded_full()
                        .text_xs()
                        .font_weight(gpui::FontWeight::BOLD)
                        .bg(gpui::Hsla {
                            a: 0.2,
                            ..palette.primary
                        })
                        .text_color(palette.primary)
                        .child(status),
                ),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap_2()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .justify_between()
                        .font_family(fonts::LABEL)
                        .text_sm()
                        .child(
                            div()
                                .text_color(palette.on_surface_variant)
                                .child(tr(Key::SecurityScore)),
                        )
                        .child(
                            div()
                                .font_family(fonts::MONO)
                                .text_color(palette.primary)
                                .child(format!("{score}%")),
                        ),
                )
                .child(
                    div()
                        .h(px(8.))
                        .rounded_full()
                        .bg(palette.surface_container_highest)
                        .overflow_hidden()
                        .child(
                            div()
                                .h_full()
                                .rounded_full()
                                .bg(score_color)
                                .w(gpui::relative((score as f32 / 100.).clamp(0., 1.))),
                        ),
                ),
        )
        .child(
            div()
                .flex()
                .gap_4()
                .child(stat_tile(
                    palette,
                    tr(Key::WeakPasswordsLabel),
                    weak.to_string(),
                    if weak > 0 {
                        gpui::rgb(0xfbbf24).into()
                    } else {
                        palette.on_surface
                    },
                ))
                .child(stat_tile(
                    palette,
                    tr(Key::ReusedItemsLabel),
                    reused.to_string(),
                    if reused > 0 {
                        palette.accent_violet
                    } else {
                        palette.on_surface
                    },
                )),
        )
}

fn dark_web_monitor_card(
    palette: &Palette,
    window: &mut Window,
    cx: &mut Context<VaultBrowser>,
) -> impl IntoElement {
    let hover_t = animation::hover_transition("run-full-scan", window, cx);
    let t = *hover_t.evaluate(window, cx);
    let gradient = gpui::linear_gradient(
        135.,
        gpui::linear_color_stop(palette.surface_container_highest, 0.),
        gpui::linear_color_stop(palette.surface_container, 1.),
    );

    div()
        .h_full()
        .p_6()
        .rounded_2xl()
        .bg(gradient)
        .border_1()
        .border_color(gpui::Hsla {
            a: 0.1,
            ..palette.outline_variant
        })
        .flex()
        .flex_col()
        .justify_between()
        .child(
            div()
                .flex()
                .flex_col()
                .gap_2()
                .child(icon("security", px(28.), palette.primary))
                .child(
                    div()
                        .font_family(fonts::HEADLINE)
                        .font_weight(gpui::FontWeight::BOLD)
                        .text_color(palette.on_surface)
                        .child(tr(Key::DarkWebMonitor)),
                )
                .child(
                    div()
                        .text_sm()
                        .text_color(palette.on_surface_variant)
                        .child(tr(Key::DarkWebMonitorNote)),
                ),
        )
        .child(
            div()
                .id("run-full-scan")
                .flex()
                .items_center()
                .gap_2()
                .cursor_pointer()
                .font_family(fonts::LABEL)
                .font_weight(gpui::FontWeight::BOLD)
                .text_color(palette.primary)
                .child(fonts::tracked_text(tr(Key::RunFullScan), px(12.), 0.2).text_xs())
                .child(
                    div()
                        .child(icon("arrow_forward", px(14.), palette.primary))
                        .ml(px(4. * t)),
                )
                .on_hover(move |is_hovered, _, cx| {
                    hover_t.update(cx, |v, cx| {
                        *v = *is_hovered as u8 as f32;
                        cx.notify();
                    });
                })
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|_this, _, _, cx| {
                        cx.emit(VaultBrowserEvent::NavigateToBreachMonitor);
                    }),
                ),
        )
}

fn stat_tile(
    palette: &Palette,
    label: &'static str,
    value: impl Into<SharedString>,
    value_color: gpui::Hsla,
) -> impl IntoElement {
    div()
        .flex_1()
        .flex()
        .flex_col()
        .gap_1()
        .p_4()
        .rounded_xl()
        .bg(palette.surface_container_high)
        .child(
            fonts::tracked_text(label, px(10.), 0.1)
                .text_size(px(10.))
                .font_family(fonts::LABEL)
                .text_color(palette.outline_variant),
        )
        .child(
            div()
                .font_family(fonts::HEADLINE)
                .text_2xl()
                .font_weight(gpui::FontWeight::BOLD)
                .text_color(value_color)
                .child(value.into()),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use vela_desktop_core::vault::VaultMeta;

    fn meta(id: &str, name: &str) -> VaultMeta {
        let now = Utc::now();
        VaultMeta {
            rich: Default::default(),
            id: id.to_string(),
            name: name.to_string(),
            notes: None,
            created_at: now,
            updated_at: now,
            last_modified_device: None,
            favorite: false,
            shared: false,
            share_recipient: None,
        }
    }

    fn secure_note(id: &str, content: &str) -> VaultItem {
        VaultItem::SecureNote {
            meta: meta(id, "My note"),
            title: "My note".to_string(),
            content: content.to_string(),
        }
    }

    /// A secure note has no password/card/username, so before this fix its row
    /// copy icon always fell through to the "Nothing to copy" toast.
    #[test]
    fn secure_note_row_copy_returns_content() {
        let items = vec![secure_note("n1", "my secret note")];
        assert_eq!(
            resolve_copy_value(&items, "n1", Some(CopySource::SecureNote)),
            Some((tr(Key::SecureNote), "my secret note".to_string())),
        );
    }

    #[test]
    fn empty_secure_note_has_nothing_to_copy() {
        let items = vec![secure_note("n1", "")];
        assert_eq!(
            resolve_copy_value(&items, "n1", Some(CopySource::SecureNote)),
            None
        );
    }

    #[test]
    fn missing_item_has_nothing_to_copy() {
        let items: Vec<VaultItem> = Vec::new();
        assert_eq!(
            resolve_copy_value(&items, "gone", Some(CopySource::SecureNote)),
            None
        );
    }
}
