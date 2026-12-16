//! Deployment-defined authentication routes for the Control Worker.

use std::{future::Future, pin::Pin};
use worker::{Env, Request, Response, Result};

/// Dispatch authentication routes supplied by a deployment.
///
/// Implementations must handle only their own authentication endpoints,
/// enforce the appropriate methods and authentication protocol checks, and
/// return `Ok(None)` without consuming the request on other routes.
pub trait ControlAuthProvider {
    /// Handle an authentication endpoint, or leave it to Carrack's router.
    ///
    /// The future is local to the Worker; Workers request and environment
    /// bindings need not be `Send`.
    fn handle_auth_route<'a>(
        &'a self,
        request: &'a mut Request,
        env: &'a Env,
        path: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Response>>> + 'a>>;
}

/// Standalone Control Worker with no deployment-specific authentication routes.
pub struct NoopAuthProvider;

impl ControlAuthProvider for NoopAuthProvider {
    fn handle_auth_route<'a>(
        &'a self,
        _request: &'a mut Request,
        _env: &'a Env,
        _path: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Response>>> + 'a>> {
        Box::pin(async { Ok(None) })
    }
}
