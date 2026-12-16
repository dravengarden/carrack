//! Crash-safe local inbox for D1-authoritative executor commands.

use std::{
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use reqwest::{Method, StatusCode};
use rusqlite::{Connection, OptionalExtension as _, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::SignedHttpClient;

const PAGE_LIMIT: u8 = 20;

/// Local immutable configuration consumed by compiled command handlers.
pub struct CommandExecutionConfig {
    /// Enrolled executor role.
    pub role: String,
    /// Digest of the executor's compiled capability document.
    pub capabilities_digest_hex: String,
    /// Bounded spool tree observed by `executor.observe`.
    pub spool_directory: PathBuf,
    /// Configured maximum spool bytes.
    pub spool_limit_bytes: u64,
}

/// One complete immutable command envelope returned by the control plane.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CommandEnvelope {
    /// Stable command identity.
    pub command_id: String,
    /// Adjacent per-generation sequence.
    pub sequence: u64,
    /// Compiled handler identity.
    pub command_kind: String,
    /// Typed payload schema.
    pub command_schema: u64,
    /// Exact serialized typed payload.
    pub payload_json: String,
    /// SHA-256 of the exact payload bytes.
    pub payload_sha256_hex: String,
    /// Optional target resource generation.
    pub resource_generation: Option<u64>,
    /// Control-plane command state at fetch time.
    pub state: String,
    /// Earliest permitted execution time.
    pub not_before_ms: u64,
    /// Exclusive command expiry.
    pub expires_at_ms: u64,
    /// Control-plane creation time.
    pub created_at_ms: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CommandPage {
    schema: String,
    executor_id: String,
    executor_generation: u64,
    after: u64,
    through: u64,
    page_root_hex: String,
    commands: Vec<CommandEnvelope>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Acceptance {
    schema: String,
    #[serde(rename = "acceptance_id")]
    id: String,
    command_id: String,
    executor_id: String,
    executor_generation: u64,
    sequence: u64,
    payload_sha256_hex: String,
    accepted_at_ms: u64,
}

#[derive(Serialize)]
struct AcceptBody<'a> {
    sequence: u64,
    payload_sha256_hex: &'a str,
}

#[derive(Debug)]
struct PendingAcceptance {
    command_id: String,
    sequence: u64,
    payload_sha256_hex: String,
}

#[derive(Debug)]
struct PendingResult {
    command_id: String,
    body_json: String,
    result_sha256_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObserveCommand {
    schema: String,
}

#[derive(Serialize)]
struct ObserveResult<'a> {
    observation_schema: u8,
    agent_release_sha256_hex: &'a str,
    role: &'a str,
    capabilities_digest_hex: &'a str,
    local_state: &'a str,
    agent_clock_ms: u64,
    uptime_ms: u64,
    spool_used_bytes: u64,
    spool_limit_bytes: u64,
    receipt_outbox_files: u64,
    oldest_receipt_age_ms: u64,
}

#[derive(Serialize)]
struct ResultBody<'a> {
    sequence: u64,
    payload_sha256_hex: &'a str,
    outcome: &'static str,
    result_schema: &'static str,
    result: serde_json::Value,
    started_at_ms: u64,
    finished_at_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResultAcceptance {
    schema: String,
    result_id: String,
    command_id: String,
    executor_id: String,
    executor_generation: u64,
    sequence: u64,
    outcome: String,
    result_sha256_hex: String,
    accepted_at_ms: u64,
}

/// Durable command inbox with no command execution capability.
pub struct CommandInbox {
    database: PathBuf,
    executor_id: String,
    executor_generation: u64,
}

/// Durable command progress advertised as a non-authoritative resume hint.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CommandProgress {
    /// Highest sequence for which control-plane acceptance was persisted.
    pub last_accepted_sequence: u64,
    /// Highest sequence whose result acknowledgement was persisted.
    pub last_completed_sequence: u64,
}

impl CommandInbox {
    /// Opens or creates one executor-generation-bound inbox.
    ///
    /// # Errors
    ///
    /// Fails if `SQLite` cannot initialize or the existing identity differs.
    pub fn open(
        database: PathBuf,
        executor_id: String,
        executor_generation: u64,
    ) -> Result<Self, Error> {
        if executor_generation == 0 {
            return Err(Error::Protocol("executor generation must be positive"));
        }
        let inbox = Self {
            database,
            executor_id,
            executor_generation,
        };
        inbox.initialize()?;
        Ok(inbox)
    }

    /// Replays pending acceptance receipts, then fetches and durably stores one page.
    ///
    /// This method never executes a command.
    ///
    /// # Errors
    ///
    /// Fails closed on HTTP, protocol integrity, identity, sequence, or `SQLite` errors.
    pub async fn synchronize_once(
        &self,
        client: &SignedHttpClient,
        execution: &CommandExecutionConfig,
    ) -> Result<usize, Error> {
        self.expire_local_commands(unix_millis(SystemTime::now())?)?;
        for pending in self.pending_acceptances()? {
            let accepted_at_ms = self.accept(client, &pending).await?;
            self.mark_accepted(&pending, accepted_at_ms)?;
        }
        self.execute_accepted(client, execution).await?;
        self.flush_results(client).await?;
        let after = self.last_fetched()?;
        let path = format!(
            "/api/v1/agents/{}/commands?after={after}&limit={PAGE_LIMIT}",
            self.executor_id
        );
        let response = client.send(Method::GET, &path, None, Vec::new()).await?;
        let status = response.status();
        let body = response.bytes().await?;
        if status != StatusCode::OK {
            return Err(Error::HttpStatus(status.as_u16()));
        }
        let page = serde_json::from_slice::<CommandPage>(&body)?;
        self.validate_page(&page, after)?;
        self.persist_page(&page)?;
        self.expire_local_commands(unix_millis(SystemTime::now())?)?;
        for pending in self.pending_acceptances()? {
            let accepted_at_ms = self.accept(client, &pending).await?;
            self.mark_accepted(&pending, accepted_at_ms)?;
        }
        self.execute_accepted(client, execution).await?;
        self.flush_results(client).await?;
        Ok(page.commands.len())
    }

    /// Reads crash-safe resume progress from the local inbox.
    ///
    /// # Errors
    ///
    /// Fails if `SQLite` cannot read the inbox or contains a negative sequence.
    pub fn progress(&self) -> Result<CommandProgress, Error> {
        let (accepted, completed) = connection(&self.database)?.query_row(
            "SELECT
               COALESCE(MAX(CASE WHEN accepted_at_ms IS NOT NULL THEN sequence END), 0),
               COALESCE(MAX(CASE WHEN local_state = 'result_delivered'
                                 THEN sequence END), 0)
               FROM inbox",
            [],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
        )?;
        Ok(CommandProgress {
            last_accepted_sequence: u64::try_from(accepted)
                .map_err(|_| Error::Protocol("negative accepted command cursor"))?,
            last_completed_sequence: u64::try_from(completed)
                .map_err(|_| Error::Protocol("negative completed command cursor"))?,
        })
    }

    fn initialize(&self) -> Result<(), Error> {
        if let Some(parent) = self.database.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let connection = connection(&self.database)?;
        migrate_inbox(&connection)?;
        connection.execute_batch(
            "CREATE TABLE IF NOT EXISTS inbox (
                 sequence INTEGER PRIMARY KEY,
                 command_id TEXT NOT NULL UNIQUE,
                 command_kind TEXT NOT NULL,
                 command_schema INTEGER NOT NULL,
                 payload_json TEXT NOT NULL,
                 payload_sha256_hex TEXT NOT NULL,
                 resource_generation INTEGER,
                 control_state TEXT NOT NULL,
                 not_before_ms INTEGER NOT NULL,
                 expires_at_ms INTEGER NOT NULL,
                 created_at_ms INTEGER NOT NULL,
                 local_state TEXT NOT NULL CHECK (
                     local_state IN (
                         'pending_accept', 'accepted', 'result_pending',
                         'result_delivered', 'expired'
                     )
                 ),
                 accepted_at_ms INTEGER
             );
             CREATE TABLE IF NOT EXISTS outbox (
                 command_id TEXT PRIMARY KEY REFERENCES inbox(command_id),
                 body_json TEXT NOT NULL,
                 result_sha256_hex TEXT NOT NULL,
                 created_at_ms INTEGER NOT NULL,
                 delivered_at_ms INTEGER
             );
             CREATE TABLE IF NOT EXISTS agent_cursor (
                 singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                 executor_id TEXT NOT NULL,
                 executor_generation INTEGER NOT NULL,
                 last_fetched INTEGER NOT NULL
             );",
        )?;
        connection.execute(
            "INSERT OR IGNORE INTO agent_cursor
             (singleton, executor_id, executor_generation, last_fetched)
             VALUES (1, ?1, ?2, 0)",
            params![self.executor_id, sql_u64(self.executor_generation)?],
        )?;
        let identity = connection.query_row(
            "SELECT executor_id, executor_generation FROM agent_cursor WHERE singleton = 1",
            [],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
        )?;
        if identity != (self.executor_id.clone(), sql_u64(self.executor_generation)?) {
            return Err(Error::IdentityConflict);
        }
        Ok(())
    }

    fn expire_local_commands(&self, now_ms: u64) -> Result<(), Error> {
        connection(&self.database)?.execute(
            "UPDATE inbox SET local_state = 'expired'
              WHERE local_state IN ('pending_accept', 'accepted')
                AND expires_at_ms <= ?1",
            params![sql_u64(now_ms)?],
        )?;
        Ok(())
    }

    fn last_fetched(&self) -> Result<u64, Error> {
        let value = connection(&self.database)?.query_row(
            "SELECT last_fetched FROM agent_cursor WHERE singleton = 1",
            [],
            |row| row.get::<_, i64>(0),
        )?;
        u64::try_from(value).map_err(|_| Error::Protocol("negative local command cursor"))
    }

    fn pending_acceptances(&self) -> Result<Vec<PendingAcceptance>, Error> {
        let connection = connection(&self.database)?;
        let mut statement = connection.prepare(
            "SELECT command_id, sequence, payload_sha256_hex FROM inbox
              WHERE local_state = 'pending_accept' ORDER BY sequence",
        )?;
        Ok(statement
            .query_map([], |row| {
                Ok(PendingAcceptance {
                    command_id: row.get(0)?,
                    sequence: u64::try_from(row.get::<_, i64>(1)?)
                        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(1, i64::MIN))?,
                    payload_sha256_hex: row.get(2)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?)
    }

    async fn accept(
        &self,
        client: &SignedHttpClient,
        pending: &PendingAcceptance,
    ) -> Result<u64, Error> {
        let path = format!(
            "/api/v1/agents/{}/commands/{}:accept",
            self.executor_id, pending.command_id
        );
        let body = serde_json::to_vec(&AcceptBody {
            sequence: pending.sequence,
            payload_sha256_hex: &pending.payload_sha256_hex,
        })?;
        let response = client
            .send(Method::POST, &path, Some("application/json"), body)
            .await?;
        let status = response.status();
        let body = response.bytes().await?;
        if status != StatusCode::OK {
            return Err(Error::HttpStatus(status.as_u16()));
        }
        let acceptance = serde_json::from_slice::<Acceptance>(&body)?;
        if acceptance.schema != "carrack-agent-command-acceptance/v1"
            || acceptance.executor_id != self.executor_id
            || acceptance.executor_generation != self.executor_generation
            || acceptance.command_id != pending.command_id
            || acceptance.sequence != pending.sequence
            || acceptance.payload_sha256_hex != pending.payload_sha256_hex
            || !valid_prefixed_digest(&acceptance.id, "command_accept_")
            || acceptance.accepted_at_ms == 0
        {
            return Err(Error::Protocol("acceptance evidence mismatch"));
        }
        Ok(acceptance.accepted_at_ms)
    }

    fn mark_accepted(&self, pending: &PendingAcceptance, accepted_at_ms: u64) -> Result<(), Error> {
        let changed = connection(&self.database)?.execute(
            "UPDATE inbox SET local_state = 'accepted', accepted_at_ms = ?1
              WHERE command_id = ?2 AND sequence = ?3 AND payload_sha256_hex = ?4
                AND local_state = 'pending_accept'",
            params![
                sql_u64(accepted_at_ms)?,
                pending.command_id,
                sql_u64(pending.sequence)?,
                pending.payload_sha256_hex
            ],
        )?;
        if changed != 1 {
            return Err(Error::Protocol("local acceptance transition conflict"));
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "closed handler validation and its atomic durable outbox transition stay together"
    )]
    async fn execute_accepted(
        &self,
        client: &SignedHttpClient,
        execution: &CommandExecutionConfig,
    ) -> Result<(), Error> {
        if execution.spool_limit_bytes == 0
            || !valid_digest(&execution.capabilities_digest_hex)
            || !valid_identifier(&execution.role)
        {
            return Err(Error::Protocol("invalid command execution configuration"));
        }
        loop {
            let read_connection = connection(&self.database)?;
            let command = read_connection
                .query_row(
                    "SELECT sequence, command_id, command_kind, command_schema,
                            payload_json, payload_sha256_hex, not_before_ms,
                            expires_at_ms
                       FROM inbox WHERE local_state = 'accepted'
                      ORDER BY sequence LIMIT 1",
                    [],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, i64>(3)?,
                            row.get::<_, String>(4)?,
                            row.get::<_, String>(5)?,
                            row.get::<_, i64>(6)?,
                            row.get::<_, i64>(7)?,
                        ))
                    },
                )
                .optional()?;
            let Some((
                sequence,
                command_id,
                kind,
                schema,
                payload_json,
                payload_digest,
                not_before_ms,
                expires_at_ms,
            )) = command
            else {
                return Ok(());
            };
            let now_ms = unix_millis(SystemTime::now())?;
            let not_before_ms = u64::try_from(not_before_ms)
                .map_err(|_| Error::Protocol("negative command not-before time"))?;
            let expires_at_ms = u64::try_from(expires_at_ms)
                .map_err(|_| Error::Protocol("negative command expiry time"))?;
            if now_ms < not_before_ms {
                return Ok(());
            }
            if now_ms >= expires_at_ms {
                self.expire_local_commands(now_ms)?;
                continue;
            }
            self.mark_running(
                client,
                &command_id,
                u64::try_from(sequence)
                    .map_err(|_| Error::Protocol("negative accepted command sequence"))?,
                &payload_digest,
            )
            .await?;
            let sequence = u64::try_from(sequence)
                .map_err(|_| Error::Protocol("negative accepted command sequence"))?;
            if kind != "executor.observe" || schema != 1 {
                let result = serde_json::json!({
                    "error_schema": 1,
                    "code": "unsupported_command",
                    "message": "No compiled handler is available for this command kind and schema",
                    "retryable": false
                });
                self.persist_result(
                    &command_id,
                    sequence,
                    &payload_digest,
                    "rejected",
                    "carrack.executor.command-rejection/v1",
                    result,
                    now_ms,
                    now_ms,
                )?;
                continue;
            }
            let Ok(payload) = serde_json::from_str::<ObserveCommand>(&payload_json) else {
                self.persist_result(
                    &command_id,
                    sequence,
                    &payload_digest,
                    "rejected",
                    "carrack.executor.command-rejection/v1",
                    serde_json::json!({
                        "error_schema": 1,
                        "code": "invalid_command_payload",
                        "message": "The typed command payload is invalid",
                        "retryable": false
                    }),
                    now_ms,
                    now_ms,
                )?;
                continue;
            };
            if payload.schema != "carrack.executor.observe/v1" {
                self.persist_result(
                    &command_id,
                    sequence,
                    &payload_digest,
                    "rejected",
                    "carrack.executor.command-rejection/v1",
                    serde_json::json!({
                        "error_schema": 1,
                        "code": "unsupported_payload_schema",
                        "message": "The command payload schema is not supported",
                        "retryable": false
                    }),
                    now_ms,
                    now_ms,
                )?;
                continue;
            }
            let started_at_ms = now_ms;
            let (outcome, result_schema, result, finished_at_ms) =
                if let Ok((result, finished_at_ms)) = build_observe_result(execution) {
                    (
                        "succeeded",
                        "carrack.executor.observe-result/v1",
                        result,
                        finished_at_ms,
                    )
                } else {
                    let finished_at_ms = unix_millis(SystemTime::now())?;
                    (
                        "failed",
                        "carrack.executor.command-failure/v1",
                        serde_json::json!({
                            "error_schema": 1,
                            "code": "handler_io_failed",
                            "message": "The compiled handler could not read required local state",
                            "retryable": true
                        }),
                        finished_at_ms,
                    )
                };
            let body = ResultBody {
                sequence,
                payload_sha256_hex: &payload_digest,
                outcome,
                result_schema,
                result,
                started_at_ms,
                finished_at_ms,
            };
            self.persist_result_body(&command_id, &body, finished_at_ms)?;
        }
    }

    async fn mark_running(
        &self,
        client: &SignedHttpClient,
        command_id: &str,
        sequence: u64,
        payload_sha256_hex: &str,
    ) -> Result<(), Error> {
        let path = format!(
            "/api/v1/agents/{}/commands/{command_id}:running",
            self.executor_id
        );
        let body = serde_json::to_vec(&AcceptBody {
            sequence,
            payload_sha256_hex,
        })?;
        let response = client
            .send(Method::POST, &path, Some("application/json"), body)
            .await?;
        let status = response.status();
        let body = response.bytes().await?;
        if status != StatusCode::OK {
            return Err(Error::HttpStatus(status.as_u16()));
        }
        let acceptance = serde_json::from_slice::<Acceptance>(&body)?;
        if acceptance.schema != "carrack-agent-command-running-acceptance/v1"
            || acceptance.executor_id != self.executor_id
            || acceptance.executor_generation != self.executor_generation
            || acceptance.command_id != command_id
            || acceptance.sequence != sequence
            || acceptance.payload_sha256_hex != payload_sha256_hex
            || !valid_prefixed_digest(&acceptance.id, "command_accept_")
            || acceptance.accepted_at_ms == 0
        {
            return Err(Error::Protocol("running evidence mismatch"));
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the durable terminal result binds the complete command identity and timing"
    )]
    fn persist_result(
        &self,
        command_id: &str,
        sequence: u64,
        payload_sha256_hex: &str,
        outcome: &'static str,
        result_schema: &'static str,
        result: serde_json::Value,
        started_at_ms: u64,
        finished_at_ms: u64,
    ) -> Result<(), Error> {
        self.persist_result_body(
            command_id,
            &ResultBody {
                sequence,
                payload_sha256_hex,
                outcome,
                result_schema,
                result,
                started_at_ms,
                finished_at_ms,
            },
            finished_at_ms,
        )
    }

    fn persist_result_body(
        &self,
        command_id: &str,
        body: &ResultBody<'_>,
        created_at_ms: u64,
    ) -> Result<(), Error> {
        let body_json = serde_json::to_string(body)?;
        let result_json = serde_json::to_string(&body.result)?;
        let result_sha256_hex = hex::encode(Sha256::digest(result_json.as_bytes()));
        let mut connection = connection(&self.database)?;
        let transaction = connection.transaction()?;
        transaction.execute(
            "INSERT INTO outbox
             (command_id, body_json, result_sha256_hex, created_at_ms, delivered_at_ms)
             VALUES (?1, ?2, ?3, ?4, NULL)",
            params![
                command_id,
                body_json,
                result_sha256_hex,
                sql_u64(created_at_ms)?
            ],
        )?;
        let changed = transaction.execute(
            "UPDATE inbox SET local_state = 'result_pending'
              WHERE command_id = ?1 AND local_state = 'accepted'",
            params![command_id],
        )?;
        if changed != 1 {
            return Err(Error::Protocol("accepted command changed during execution"));
        }
        transaction.commit()?;
        Ok(())
    }

    async fn flush_results(&self, client: &SignedHttpClient) -> Result<(), Error> {
        loop {
            let pending = self.pending_result()?;
            let Some(pending) = pending else {
                return Ok(());
            };
            let path = format!(
                "/api/v1/agents/{}/commands/{}:result",
                self.executor_id, pending.command_id
            );
            let response = client
                .send(
                    Method::POST,
                    &path,
                    Some("application/json"),
                    pending.body_json.as_bytes().to_vec(),
                )
                .await?;
            let status = response.status();
            let bytes = response.bytes().await?;
            if status != StatusCode::OK {
                return Err(Error::HttpStatus(status.as_u16()));
            }
            let acceptance = serde_json::from_slice::<ResultAcceptance>(&bytes)?;
            let body = serde_json::from_str::<serde_json::Value>(&pending.body_json)?;
            let sequence = body
                .get("sequence")
                .and_then(serde_json::Value::as_u64)
                .ok_or(Error::Protocol("stored result sequence is invalid"))?;
            let outcome = body
                .get("outcome")
                .and_then(serde_json::Value::as_str)
                .ok_or(Error::Protocol("stored result outcome is invalid"))?;
            if acceptance.schema != "carrack-agent-command-result-acceptance/v1"
                || !valid_prefixed_digest(&acceptance.result_id, "command_result_")
                || acceptance.command_id != pending.command_id
                || acceptance.executor_id != self.executor_id
                || acceptance.executor_generation != self.executor_generation
                || acceptance.sequence != sequence
                || acceptance.outcome != outcome
                || acceptance.result_sha256_hex != pending.result_sha256_hex
                || acceptance.accepted_at_ms == 0
            {
                return Err(Error::Protocol("command result acceptance mismatch"));
            }
            self.mark_result_delivered(&pending.command_id, acceptance.accepted_at_ms)?;
        }
    }

    fn pending_result(&self) -> Result<Option<PendingResult>, Error> {
        Ok(connection(&self.database)?
            .query_row(
                "SELECT o.command_id, o.body_json, o.result_sha256_hex
                   FROM outbox o JOIN inbox i USING (command_id)
                  WHERE i.local_state = 'result_pending'
                    AND o.delivered_at_ms IS NULL
                  ORDER BY i.sequence LIMIT 1",
                [],
                |row| {
                    Ok(PendingResult {
                        command_id: row.get(0)?,
                        body_json: row.get(1)?,
                        result_sha256_hex: row.get(2)?,
                    })
                },
            )
            .optional()?)
    }

    fn mark_result_delivered(&self, command_id: &str, accepted_at_ms: u64) -> Result<(), Error> {
        let mut connection = connection(&self.database)?;
        let transaction = connection.transaction()?;
        transaction.execute(
            "UPDATE outbox SET delivered_at_ms = ?1
              WHERE command_id = ?2 AND delivered_at_ms IS NULL",
            params![sql_u64(accepted_at_ms)?, command_id],
        )?;
        let changed = transaction.execute(
            "UPDATE inbox SET local_state = 'result_delivered'
              WHERE command_id = ?1 AND local_state = 'result_pending'",
            params![command_id],
        )?;
        if changed != 1 {
            return Err(Error::Protocol("local result transition conflict"));
        }
        transaction.commit()?;
        Ok(())
    }

    fn validate_page(&self, page: &CommandPage, after: u64) -> Result<(), Error> {
        if page.schema != "carrack-agent-command-page/v1"
            || page.executor_id != self.executor_id
            || page.executor_generation != self.executor_generation
            || page.after != after
            || page.commands.len() > usize::from(PAGE_LIMIT)
            || page.through
                != page
                    .commands
                    .last()
                    .map_or(after, |command| command.sequence)
            || !valid_digest(&page.page_root_hex)
            || page_root(
                &page.executor_id,
                page.executor_generation,
                page.after,
                &page.commands,
            ) != page.page_root_hex
        {
            return Err(Error::Protocol("command page evidence mismatch"));
        }
        for (command, expected) in page.commands.iter().zip(after.saturating_add(1)..) {
            if command.sequence != expected
                || !valid_prefixed_digest(&command.command_id, "cmd_")
                || !valid_digest(&command.payload_sha256_hex)
                || hex::encode(Sha256::digest(command.payload_json.as_bytes()))
                    != command.payload_sha256_hex
                || command.expires_at_ms <= command.not_before_ms
            {
                return Err(Error::Protocol("invalid command envelope"));
            }
        }
        Ok(())
    }

    fn persist_page(&self, page: &CommandPage) -> Result<(), Error> {
        let mut connection = connection(&self.database)?;
        let transaction = connection.transaction()?;
        for command in &page.commands {
            transaction.execute(
                "INSERT INTO inbox
                 (sequence, command_id, command_kind, command_schema, payload_json,
                  payload_sha256_hex, resource_generation, control_state, not_before_ms,
                  expires_at_ms, created_at_ms, local_state, accepted_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11,
                         'pending_accept', NULL)",
                params![
                    sql_u64(command.sequence)?,
                    command.command_id,
                    command.command_kind,
                    sql_u64(command.command_schema)?,
                    command.payload_json,
                    command.payload_sha256_hex,
                    command.resource_generation.map(sql_u64).transpose()?,
                    command.state,
                    sql_u64(command.not_before_ms)?,
                    sql_u64(command.expires_at_ms)?,
                    sql_u64(command.created_at_ms)?,
                ],
            )?;
        }
        let changed = transaction.execute(
            "UPDATE agent_cursor SET last_fetched = ?1 WHERE singleton = 1 AND last_fetched = ?2",
            params![sql_u64(page.through)?, sql_u64(page.after)?],
        )?;
        if changed != 1 {
            return Err(Error::Protocol("local command cursor changed concurrently"));
        }
        transaction.commit()?;
        Ok(())
    }
}

fn migrate_inbox(connection: &Connection) -> Result<(), Error> {
    let schema = connection
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'inbox'",
            [],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    if schema.is_some_and(|sql| !sql.contains("'expired'")) {
        connection.execute_batch(
            "PRAGMA foreign_keys = OFF;
             BEGIN IMMEDIATE;
             CREATE TABLE inbox_migrated (
                 sequence INTEGER PRIMARY KEY,
                 command_id TEXT NOT NULL UNIQUE,
                 command_kind TEXT NOT NULL,
                 command_schema INTEGER NOT NULL,
                 payload_json TEXT NOT NULL,
                 payload_sha256_hex TEXT NOT NULL,
                 resource_generation INTEGER,
                 control_state TEXT NOT NULL,
                 not_before_ms INTEGER NOT NULL,
                 expires_at_ms INTEGER NOT NULL,
                 created_at_ms INTEGER NOT NULL,
                 local_state TEXT NOT NULL CHECK (
                     local_state IN (
                         'pending_accept', 'accepted', 'result_pending',
                         'result_delivered', 'expired'
                     )
                 ),
                 accepted_at_ms INTEGER
             );
             INSERT INTO inbox_migrated
             SELECT sequence, command_id, command_kind, command_schema, payload_json,
                    payload_sha256_hex, resource_generation, control_state,
                    not_before_ms, expires_at_ms, created_at_ms, local_state,
                    accepted_at_ms
               FROM inbox;
             DROP TABLE inbox;
             ALTER TABLE inbox_migrated RENAME TO inbox;
             COMMIT;
             PRAGMA foreign_keys = ON;",
        )?;
    }
    Ok(())
}

fn connection(path: &Path) -> Result<Connection, Error> {
    let connection = Connection::open(path)?;
    connection.pragma_update(None, "journal_mode", "WAL")?;
    connection.pragma_update(None, "synchronous", "FULL")?;
    connection.pragma_update(None, "foreign_keys", "ON")?;
    connection.busy_timeout(std::time::Duration::from_secs(5))?;
    Ok(connection)
}

#[derive(Default)]
struct SpoolSummary {
    used_bytes: u64,
    receipt_files: u64,
    oldest_modified: Option<SystemTime>,
    oldest_receipt_age_ms: u64,
}

fn summarize_spool(root: &Path) -> Result<SpoolSummary, Error> {
    let now = SystemTime::now();
    let mut summary = SpoolSummary::default();
    let mut directories = vec![root.to_path_buf()];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(&directory)? {
            let entry = entry?;
            let metadata = entry.metadata()?;
            if metadata.file_type().is_symlink() {
                return Err(Error::Protocol("spool contains a symlink"));
            }
            if metadata.is_dir() {
                directories.push(entry.path());
            } else if metadata.is_file() {
                let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                    continue;
                };
                if !is_pending_spool_file(&name) {
                    continue;
                }
                summary.used_bytes = summary
                    .used_bytes
                    .checked_add(metadata.len())
                    .ok_or(Error::Protocol("spool byte count overflow"))?;
                if name.ends_with(".receipt.json") {
                    summary.receipt_files = summary
                        .receipt_files
                        .checked_add(1)
                        .ok_or(Error::Protocol("spool file count overflow"))?;
                    if let Ok(modified) = metadata.modified() {
                        summary.oldest_modified = Some(
                            summary
                                .oldest_modified
                                .map_or(modified, |current| current.min(modified)),
                        );
                    }
                }
            }
        }
    }
    summary.oldest_receipt_age_ms = summary
        .oldest_modified
        .and_then(|modified| now.duration_since(modified).ok())
        .map_or(0, |age| u64::try_from(age.as_millis()).unwrap_or(u64::MAX));
    Ok(summary)
}

fn is_pending_spool_file(name: &str) -> bool {
    name.ends_with(".otlp.pb.gz.sealed")
        || name.ends_with(".otlp.pb.gz.sealed.uploading")
        || name.ends_with(".receipt.json")
        || (name.starts_with('.') && name.ends_with(".partial"))
}

fn build_observe_result(
    execution: &CommandExecutionConfig,
) -> Result<(serde_json::Value, u64), Error> {
    let spool = summarize_spool(&execution.spool_directory)?;
    let release_sha256_hex = running_release_sha256()?;
    let finished_at_ms = unix_millis(SystemTime::now())?;
    let result = ObserveResult {
        observation_schema: 1,
        agent_release_sha256_hex: &release_sha256_hex,
        role: &execution.role,
        capabilities_digest_hex: &execution.capabilities_digest_hex,
        local_state: if spool.used_bytes > execution.spool_limit_bytes {
            "degraded"
        } else {
            "active"
        },
        agent_clock_ms: finished_at_ms,
        uptime_ms: linux_uptime_ms()?,
        spool_used_bytes: spool.used_bytes,
        spool_limit_bytes: execution.spool_limit_bytes,
        receipt_outbox_files: spool.receipt_files,
        oldest_receipt_age_ms: spool.oldest_receipt_age_ms,
    };
    Ok((serde_json::to_value(result)?, finished_at_ms))
}

fn running_release_sha256() -> Result<String, Error> {
    let executable = std::env::current_exe()?;
    let bytes = fs::read(executable)?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

fn linux_uptime_ms() -> Result<u64, Error> {
    let uptime = fs::read_to_string("/proc/uptime")?;
    let value = uptime
        .split_whitespace()
        .next()
        .ok_or(Error::Protocol("Linux uptime is missing"))?;
    let (seconds, fraction) = value.split_once('.').unwrap_or((value, ""));
    let seconds = seconds
        .parse::<u64>()
        .map_err(|_| Error::Protocol("Linux uptime is invalid"))?;
    let mut fraction_ms = 0_u64;
    for (index, byte) in fraction.bytes().take(3).enumerate() {
        if !byte.is_ascii_digit() {
            return Err(Error::Protocol("Linux uptime is invalid"));
        }
        let place = [100_u64, 10, 1][index];
        fraction_ms += u64::from(byte - b'0') * place;
    }
    seconds
        .checked_mul(1000)
        .and_then(|value| value.checked_add(fraction_ms))
        .ok_or(Error::Protocol("Linux uptime exceeds integer range"))
}

fn unix_millis(time: SystemTime) -> Result<u64, Error> {
    u64::try_from(
        time.duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Protocol("system clock predates Unix epoch"))?
            .as_millis(),
    )
    .map_err(|_| Error::Protocol("system clock exceeds integer range"))
}

fn sql_u64(value: u64) -> Result<i64, Error> {
    i64::try_from(value).map_err(|_| Error::Protocol("integer exceeds SQLite range"))
}

fn append_field(hasher: &mut Sha256, value: &[u8]) {
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value);
}

fn page_root(
    executor_id: &str,
    generation: u64,
    after: u64,
    commands: &[CommandEnvelope],
) -> String {
    let mut hasher = Sha256::new();
    append_field(&mut hasher, b"carrack-agent-command-page-v1");
    append_field(&mut hasher, executor_id.as_bytes());
    hasher.update(generation.to_be_bytes());
    hasher.update(after.to_be_bytes());
    hasher.update((commands.len() as u64).to_be_bytes());
    for command in commands {
        hasher.update(command.sequence.to_be_bytes());
        append_field(&mut hasher, command.command_id.as_bytes());
        append_field(&mut hasher, command.command_kind.as_bytes());
        hasher.update(command.command_schema.to_be_bytes());
        append_field(&mut hasher, command.payload_sha256_hex.as_bytes());
        match command.resource_generation {
            Some(generation) => {
                hasher.update([1]);
                hasher.update(generation.to_be_bytes());
            }
            None => hasher.update([0]),
        }
        hasher.update(command.not_before_ms.to_be_bytes());
        hasher.update(command.expires_at_ms.to_be_bytes());
        hasher.update(command.created_at_ms.to_be_bytes());
    }
    hex::encode(hasher.finalize())
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn valid_identifier(value: &str) -> bool {
    (3..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn valid_prefixed_digest(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(|digest| {
        digest.len() == 40
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    })
}

/// Command-inbox failure.
#[derive(Debug, Error)]
pub enum Error {
    /// `SQLite` storage failed.
    #[error("command inbox SQLite failed: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// Local filesystem failed.
    #[error("command inbox filesystem failed: {0}")]
    Io(#[from] std::io::Error),
    /// Signed request construction or transmission failed.
    #[error("signed control request failed: {0}")]
    SignedHttp(#[from] crate::Error),
    /// Reading a response body failed.
    #[error("control response body failed: {0}")]
    Http(#[from] reqwest::Error),
    /// The response was not the closed JSON protocol.
    #[error("command protocol JSON failed: {0}")]
    Json(#[from] serde_json::Error),
    /// The control plane returned a non-success response.
    #[error("command control endpoint returned HTTP {0}")]
    HttpStatus(u16),
    /// Existing state belongs to another executor generation.
    #[error("command inbox executor identity conflicts with requested identity")]
    IdentityConflict,
    /// Integrity or state-transition evidence disagreed.
    #[error("{0}")]
    Protocol(&'static str),
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn command(sequence: u64) -> CommandEnvelope {
        let payload_json = "{}".to_owned();
        CommandEnvelope {
            command_id: format!("cmd_{sequence:040x}"),
            sequence,
            command_kind: "executor.observe".to_owned(),
            command_schema: 1,
            payload_sha256_hex: hex::encode(Sha256::digest(payload_json.as_bytes())),
            payload_json,
            resource_generation: None,
            state: "queued".to_owned(),
            not_before_ms: 1,
            expires_at_ms: 3,
            created_at_ms: 1,
        }
    }

    fn page(commands: Vec<CommandEnvelope>) -> CommandPage {
        let after = 0;
        CommandPage {
            schema: "carrack-agent-command-page/v1".to_owned(),
            executor_id: "hawk".to_owned(),
            executor_generation: 1,
            through: commands.last().map_or(after, |command| command.sequence),
            page_root_hex: page_root("hawk", 1, after, &commands),
            after,
            commands,
        }
    }

    #[test]
    fn spool_summary_ignores_cursor_and_counts_pending_payloads() {
        let root = tempdir().unwrap();
        fs::write(root.path().join("journal.cursor"), b"cursor").unwrap();
        fs::write(
            root.path().join("host-logs-1-2-digest.otlp.pb.gz.sealed"),
            b"123",
        )
        .unwrap();
        fs::create_dir(root.path().join("receipt-outbox")).unwrap();
        fs::write(root.path().join("receipt-outbox/a.receipt.json"), b"12345").unwrap();

        let summary = summarize_spool(root.path()).unwrap();
        assert_eq!(summary.used_bytes, 8);
        assert_eq!(summary.receipt_files, 1);
    }

    #[test]
    fn page_is_atomically_persisted_before_acceptance() {
        let root = tempdir().unwrap();
        let inbox =
            CommandInbox::open(root.path().join("inbox.sqlite"), "hawk".to_owned(), 1).unwrap();
        let page = page(vec![command(1), command(2)]);
        inbox.validate_page(&page, 0).unwrap();
        inbox.persist_page(&page).unwrap();
        assert_eq!(inbox.last_fetched().unwrap(), 2);
        let pending = inbox.pending_acceptances().unwrap();
        assert_eq!(pending.len(), 2);
        assert_eq!(pending[0].sequence, 1);
    }

    #[test]
    fn generation_conflict_and_sequence_gap_fail_closed() {
        let root = tempdir().unwrap();
        let path = root.path().join("inbox.sqlite");
        CommandInbox::open(path.clone(), "hawk".to_owned(), 1).unwrap();
        assert!(matches!(
            CommandInbox::open(path, "hawk".to_owned(), 2),
            Err(Error::IdentityConflict)
        ));
        let inbox =
            CommandInbox::open(root.path().join("other.sqlite"), "hawk".to_owned(), 1).unwrap();
        let gap = page(vec![command(2)]);
        assert!(inbox.validate_page(&gap, 0).is_err());
    }

    #[test]
    fn expired_commands_do_not_block_later_sequences() {
        let root = tempdir().unwrap();
        let inbox =
            CommandInbox::open(root.path().join("inbox.sqlite"), "hawk".to_owned(), 1).unwrap();
        let page = page(vec![command(1), command(2)]);
        inbox.persist_page(&page).unwrap();
        inbox.expire_local_commands(3).unwrap();
        assert!(inbox.pending_acceptances().unwrap().is_empty());
        let connection = connection(&inbox.database).unwrap();
        let expired = connection
            .query_row(
                "SELECT COUNT(*) FROM inbox WHERE local_state = 'expired'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap();
        assert_eq!(expired, 2);
    }

    #[test]
    fn resume_progress_comes_only_from_durable_transitions() {
        let root = tempdir().unwrap();
        let inbox =
            CommandInbox::open(root.path().join("inbox.sqlite"), "hawk".to_owned(), 1).unwrap();
        inbox
            .persist_page(&page(vec![command(1), command(2)]))
            .unwrap();
        assert_eq!(inbox.progress().unwrap(), CommandProgress::default());
        let database = connection(&inbox.database).unwrap();
        database
            .execute(
                "UPDATE inbox SET local_state = 'result_delivered',
                                  accepted_at_ms = 10
                  WHERE sequence = 1",
                [],
            )
            .unwrap();
        database
            .execute(
                "UPDATE inbox SET local_state = 'accepted', accepted_at_ms = 11
                  WHERE sequence = 2",
                [],
            )
            .unwrap();
        assert_eq!(
            inbox.progress().unwrap(),
            CommandProgress {
                last_accepted_sequence: 2,
                last_completed_sequence: 1,
            }
        );
    }

    #[test]
    fn rejected_result_is_durable_before_delivery() {
        let root = tempdir().unwrap();
        let inbox =
            CommandInbox::open(root.path().join("inbox.sqlite"), "hawk".to_owned(), 1).unwrap();
        let command = command(1);
        let digest = command.payload_sha256_hex.clone();
        let command_id = command.command_id.clone();
        inbox.persist_page(&page(vec![command])).unwrap();
        let database = connection(&inbox.database).unwrap();
        database
            .execute(
                "UPDATE inbox SET local_state = 'accepted', accepted_at_ms = 10
                  WHERE sequence = 1",
                [],
            )
            .unwrap();
        inbox
            .persist_result(
                &command_id,
                1,
                &digest,
                "rejected",
                "carrack.executor.command-rejection/v1",
                serde_json::json!({
                    "error_schema": 1,
                    "code": "unsupported_command",
                    "message": "No compiled handler",
                    "retryable": false
                }),
                11,
                11,
            )
            .unwrap();
        let (state, body) = connection(&inbox.database)
            .unwrap()
            .query_row(
                "SELECT i.local_state, o.body_json
                   FROM inbox i JOIN outbox o USING (command_id)
                  WHERE i.command_id = ?1",
                params![command_id],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
            .unwrap();
        assert_eq!(state, "result_pending");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap()["outcome"],
            "rejected"
        );
    }
}
