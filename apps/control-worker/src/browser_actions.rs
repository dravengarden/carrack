//! Carrack-session or Cloudflare Access-authenticated browser mutations.

use worker::d1::D1Database;
use worker::{Env, Request, Response, Result};

use crate::alert_mutation;
use crate::browser_auth::{self, BrowserIdentity};
use crate::browser_session::{self, MutationAdmission, SessionIdentity};
use crate::http::{BrowserMutationRoute, error_response};

fn access_actor(identity: &BrowserIdentity) -> String {
    format!("access:{}:{}", identity.subject, identity.email)
}

fn session_actor(identity: &SessionIdentity) -> String {
    format!("session:{}", identity.subject)
}

/// Authenticate and execute one exact browser mutation route.
///
/// # Errors
///
/// Returns a Workers runtime error for session, Access, request, D1, or response failures.
pub async fn handle(
    request: &mut Request,
    env: &Env,
    database: &D1Database,
    route: BrowserMutationRoute,
    now_ms: u64,
) -> Result<Response> {
    let actor = match browser_session::authenticate_mutation(request, env, database, now_ms).await?
    {
        MutationAdmission::Authenticated(identity) => session_actor(&identity),
        MutationAdmission::Rejected {
            code,
            message,
            status,
        } => return error_response(code, message, status),
        MutationAdmission::NotPresented => {
            let Some(identity) = browser_auth::authenticate_mutation(request, env).await? else {
                return error_response(
                    "browser_mutation_authentication_required",
                    "Same-origin browser authentication is required",
                    401,
                );
            };
            if !browser_auth::can_mutate(&identity, env) {
                return error_response(
                    "browser_mutation_forbidden",
                    "Access identity is read-only",
                    403,
                );
            }
            access_actor(&identity)
        }
    };
    match route {
        BrowserMutationRoute::LifecyclePolicy => {
            alert_mutation::update_lifecycle_policy_as(request, database, now_ms, &actor).await
        }
        BrowserMutationRoute::HealthPolicy => {
            alert_mutation::update_health_policy_as(request, database, now_ms, &actor).await
        }
        BrowserMutationRoute::AcknowledgeAlert(alert_id) => {
            alert_mutation::acknowledge_as(request, database, &alert_id, now_ms, &actor).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_actor_preserves_exact_verified_identity() {
        assert_eq!(
            access_actor(&BrowserIdentity {
                subject: "subject-1".to_owned(),
                email: "operator@example.com".to_owned()
            }),
            "access:subject-1:operator@example.com"
        );
    }

    #[test]
    fn session_actor_preserves_exact_verified_subject() {
        assert_eq!(
            session_actor(&SessionIdentity {
                subject: "subject-1".to_owned(),
                email: None,
                role: "operator".to_owned(),
            }),
            "session:subject-1"
        );
    }
}
