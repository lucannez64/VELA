//! Lightweight Tokio bridge for GPUI (adapted from Zed's `gpui_tokio`, Apache-2.0).

use std::future::Future;

use gpui::{App, AppContext, Global, ReadGlobal, Task};

pub use tokio::task::JoinError;

struct Defer<F: FnOnce()>(Option<F>);

impl<F: FnOnce()> Drop for Defer<F> {
    fn drop(&mut self) {
        if let Some(f) = self.0.take() {
            f();
        }
    }
}

/// Initializes the Tokio wrapper using an existing Tokio runtime handle.
pub fn init_from_handle(cx: &mut App, handle: tokio::runtime::Handle) {
    cx.set_global(GlobalTokio { handle });
}

struct GlobalTokio {
    handle: tokio::runtime::Handle,
}

impl Global for GlobalTokio {}

pub struct Tokio {}

impl Tokio {
    /// Spawns the given future on Tokio's thread pool, returning it as a GPUI
    /// task. Dropping the GPUI task aborts the underlying Tokio task.
    pub fn spawn<C, Fut, R>(cx: &C, f: Fut) -> Task<Result<R, JoinError>>
    where
        C: AppContext,
        Fut: Future<Output = R> + Send + 'static,
        R: Send + 'static,
    {
        cx.read_global(|tokio: &GlobalTokio, cx| {
            let join_handle = tokio.handle.spawn(f);
            let abort_handle = join_handle.abort_handle();
            let cancel = Defer(Some(move || {
                abort_handle.abort();
            }));
            cx.background_spawn(async move {
                let result = join_handle.await;
                drop(cancel);
                result
            })
        })
    }

    #[allow(dead_code)]
    pub fn handle(cx: &App) -> tokio::runtime::Handle {
        GlobalTokio::global(cx).handle.clone()
    }
}
