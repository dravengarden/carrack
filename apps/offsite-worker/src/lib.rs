//! Offsite backup Worker.
//!
//! Once a minute it bundles recorded objects, encrypts them, uploads them to a
//! sink and reads them back. The contract is change `chg-s75s9g` in `specs/`.
//!
//! The Worker has no public route. Control reads `/status` through a service
//! binding.

#[cfg(target_arch = "wasm32")]
mod config;
#[cfg(target_arch = "wasm32")]
mod google;
#[cfg(target_arch = "wasm32")]
mod readonly;
#[cfg(target_arch = "wasm32")]
mod run;
#[cfg(target_arch = "wasm32")]
mod sink;
#[cfg(target_arch = "wasm32")]
mod status;
#[cfg(target_arch = "wasm32")]
mod store;
#[cfg(target_arch = "wasm32")]
mod transfer;

#[cfg(target_arch = "wasm32")]
mod entry {
    use worker::{
        Context, Env, Method, Request, Response, Result, ScheduleContext, ScheduledEvent, event,
    };

    #[event(scheduled)]
    async fn scheduled(_event: ScheduledEvent, env: Env, _context: ScheduleContext) {
        if let Err(error) = crate::run::tick(&env).await {
            worker::console_error!("offsite: run failed: {error}");
        }
    }

    #[event(fetch)]
    async fn fetch(request: Request, env: Env, _context: Context) -> Result<Response> {
        if request.method() != Method::Get || request.path() != "/status" {
            return Response::error("not found", 404);
        }
        match crate::status::status(&env).await {
            Ok(status) => Response::from_json(&status),
            Err(error) => {
                worker::console_error!("offsite: status failed: {error}");
                Response::error("status unavailable", 503)
            }
        }
    }
}
