//! Bounded deletion of frozen members with an interruption-safe checkpoint.

use futures_util::{StreamExt as _, TryStreamExt as _, stream};
use serde::Deserialize;
use worker::Result;

const HEAD_CONCURRENCY: usize = 4;

#[derive(Deserialize)]
pub(crate) struct PendingBody {
    pub member_sequence: u64,
    pub body_object_key: String,
    pub body_bytes: u64,
    pub body_sha256_hex: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MemberPresence {
    PresentVerified,
    Absent,
}

pub(crate) trait PageStore {
    async fn verify_present_or_absent(&self, body: &PendingBody) -> Result<MemberPresence>;
    async fn is_absent(&self, key: &str) -> Result<bool>;
    async fn ensure_no_active_hold(&self) -> Result<()>;
    async fn delete_many(&self, keys: &[&str]) -> Result<()>;
    async fn checkpoint(&self, sequences: &[u64]) -> Result<()>;
}

pub(crate) async fn delete_page(store: &impl PageStore, bodies: &[PendingBody]) -> Result<u64> {
    if bodies.is_empty() {
        return Ok(0);
    }
    // Validate the whole page (size + frozen digest identity) before deleting
    // anything. Only persisted exact membership is accepted.
    let present: Vec<_> = stream::iter(bodies)
        .map(|body| async {
            match store.verify_present_or_absent(body).await? {
                MemberPresence::PresentVerified => {
                    Ok::<_, worker::Error>(Some(body.body_object_key.as_str()))
                }
                MemberPresence::Absent => Ok(None),
            }
        })
        .buffered(HEAD_CONCURRENCY)
        .try_collect()
        .await?;
    let keys: Vec<_> = present.into_iter().flatten().collect();
    if !keys.is_empty() {
        // Re-check retention holds immediately before executing external R2 deletes.
        store.ensure_no_active_hold().await?;
        store.delete_many(&keys).await?;
    }
    let absent: Vec<_> = stream::iter(bodies)
        .map(|body| async { store.is_absent(&body.body_object_key).await })
        .buffered(HEAD_CONCURRENCY)
        .try_collect()
        .await?;
    if absent.contains(&false) {
        return Err(worker::Error::RustError(
            "raw retirement body remains after delete".to_owned(),
        ));
    }
    // If a checkpoint fails after deletion, replay checks absence and finishes
    // the same checkpoint without deleting unrelated or replacement objects.
    let sequences: Vec<_> = bodies.iter().map(|body| body.member_sequence).collect();
    store.checkpoint(&sequences).await?;
    Ok(u64::try_from(keys.len()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::{Cell, RefCell},
        collections::BTreeMap,
        future::Future,
        task::{Context, Poll},
    };

    #[derive(Default)]
    struct Store {
        objects: RefCell<BTreeMap<String, (u64, String)>>,
        deleted: RefCell<Vec<String>>,
        checkpoints: RefCell<Vec<u64>>,
        fail_checkpoint: Cell<bool>,
        partial_delete: Cell<bool>,
        active_hold: Cell<bool>,
    }

    impl PageStore for Store {
        async fn verify_present_or_absent(&self, body: &PendingBody) -> Result<MemberPresence> {
            let Some((size, sha256)) = self.objects.borrow().get(&body.body_object_key).cloned()
            else {
                return Ok(MemberPresence::Absent);
            };
            if size != body.body_bytes || sha256 != body.body_sha256_hex {
                return Err(worker::Error::RustError(
                    "raw retirement member identity changed".to_owned(),
                ));
            }
            Ok(MemberPresence::PresentVerified)
        }

        async fn is_absent(&self, key: &str) -> Result<bool> {
            Ok(!self.objects.borrow().contains_key(key))
        }

        async fn ensure_no_active_hold(&self) -> Result<()> {
            if self.active_hold.get() {
                return Err(worker::Error::RustError(
                    "retention hold activated during retirement pass".to_owned(),
                ));
            }
            Ok(())
        }

        async fn delete_many(&self, keys: &[&str]) -> Result<()> {
            for key in keys {
                self.objects.borrow_mut().remove(*key);
                self.deleted.borrow_mut().push((*key).to_owned());
                if self.partial_delete.get() {
                    break;
                }
            }
            Ok(())
        }

        async fn checkpoint(&self, sequences: &[u64]) -> Result<()> {
            if self.fail_checkpoint.get() {
                return Err(worker::Error::RustError(
                    "injected checkpoint failure".to_owned(),
                ));
            }
            self.checkpoints.borrow_mut().extend(sequences);
            Ok(())
        }
    }

    fn run<T>(future: impl Future<Output = T>) -> T {
        let mut future = std::pin::pin!(future);
        let mut context = Context::from_waker(futures_util::task::noop_waker_ref());
        match future.as_mut().poll(&mut context) {
            Poll::Ready(result) => result,
            Poll::Pending => panic!("in-memory operations must not block"),
        }
    }

    fn fixture() -> (Store, Vec<PendingBody>) {
        let store = Store::default();
        let bodies = (0..256)
            .map(|sequence| {
                let key = format!("raw/{sequence}");
                let digest = format!("{sequence:064x}");
                store
                    .objects
                    .borrow_mut()
                    .insert(key.clone(), (10, digest.clone()));
                PendingBody {
                    member_sequence: sequence,
                    body_object_key: key,
                    body_bytes: 10,
                    body_sha256_hex: digest,
                }
            })
            .collect();
        store
            .objects
            .borrow_mut()
            .insert("unrelated".to_owned(), (10, "f".repeat(64)));
        (store, bodies)
    }

    #[test]
    fn full_historical_batch_finishes_without_sixteen_cron_ticks() {
        let (store, bodies) = fixture();
        assert_eq!(run(delete_page(&store, &bodies)).unwrap(), 256);
        assert_eq!(store.checkpoints.borrow().len(), 256);
        assert_eq!(store.objects.borrow().len(), 1);
        assert!(store.objects.borrow().contains_key("unrelated"));
    }

    #[test]
    fn changed_member_blocks_entire_page_before_any_deletion() {
        let (store, bodies) = fixture();
        // Same-size replacement with different digest must block deletion.
        store
            .objects
            .borrow_mut()
            .insert("raw/255".to_owned(), (10, "e".repeat(64)));
        assert!(run(delete_page(&store, &bodies)).is_err());
        assert!(store.deleted.borrow().is_empty());
        assert!(store.checkpoints.borrow().is_empty());

        // Hold activated mid-pass blocks deletion before delete_many runs.
        let (held_store, held_bodies) = fixture();
        held_store.active_hold.set(true);
        assert!(run(delete_page(&held_store, &held_bodies)).is_err());
        assert!(held_store.deleted.borrow().is_empty());
        assert!(held_store.checkpoints.borrow().is_empty());
    }

    #[test]
    fn crash_after_delete_replays_without_redeleting() {
        let (store, bodies) = fixture();
        store.fail_checkpoint.set(true);
        assert!(run(delete_page(&store, &bodies)).is_err());
        assert!(store.checkpoints.borrow().is_empty());
        store.fail_checkpoint.set(false);
        assert_eq!(run(delete_page(&store, &bodies)).unwrap(), 0);
        assert_eq!(store.deleted.borrow().len(), 256);
        assert_eq!(store.checkpoints.borrow().len(), 256);
    }

    #[test]
    fn partial_provider_success_does_not_checkpoint_and_is_resumable() {
        let (store, bodies) = fixture();
        store.partial_delete.set(true);
        assert!(run(delete_page(&store, &bodies)).is_err());
        assert!(store.checkpoints.borrow().is_empty());
        store.partial_delete.set(false);
        assert_eq!(run(delete_page(&store, &bodies)).unwrap(), 255);
        assert_eq!(store.checkpoints.borrow().len(), 256);
    }
}
