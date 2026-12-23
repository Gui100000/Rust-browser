//! Isolated `boa_engine` worker thread loop and DOM mutation payload accounting.

use std::sync::Arc;
use std::sync::mpsc::{Receiver, SyncSender};

use super::messages::{BatchScriptOutcome, WorkerRequest, WorkerResponse};
use crate::backend::DomMutation;
use crate::js::JsExecutionLimits;
use crate::js::boa_worker::BoaContextEngine;
use crate::js::webauthn_bridge::JsWebAuthnHost;

pub(in crate::js) fn mutation_payload_bytes(mutation: &DomMutation) -> usize {
    match mutation {
        DomMutation::InsertNode { node, .. } => {
            let mut total = node.text.len();
            for (k, v) in &node.attributes {
                total = total.saturating_add(k.len()).saturating_add(v.len());
            }
            total
        }
        DomMutation::SetAttribute { name, value, .. } => name
            .len()
            .saturating_add(value.as_ref().map_or(0, String::len)),
        DomMutation::SetText { text, .. } => text.len(),
        DomMutation::RemoveNode { .. } | DomMutation::MoveNode { .. } => 0,
    }
}

pub(in crate::js) fn run_boa_worker_thread(
    req_rx: Receiver<WorkerRequest>,
    out_tx: SyncSender<WorkerResponse>,
    ipc_host: Arc<dyn JsWebAuthnHost>,
) {
    let mut engine: Option<BoaContextEngine> = None;

    while let Ok(request) = req_rx.recv() {
        let response = match request {
            WorkerRequest::Init { limits } => {
                match BoaContextEngine::with_webauthn_host(limits, Some(Arc::clone(&ipc_host))) {
                    Ok(fresh) => {
                        engine = Some(fresh);
                        WorkerResponse::Ack
                    }
                    Err(err) => WorkerResponse::Error {
                        message: err.to_string(),
                    },
                }
            }
            WorkerRequest::Eval { script, page } => {
                let eng = match engine.as_mut() {
                    Some(existing) => existing,
                    None => match BoaContextEngine::with_webauthn_host(
                        JsExecutionLimits::default(),
                        Some(Arc::clone(&ipc_host)),
                    ) {
                        Ok(fresh) => engine.insert(fresh),
                        Err(err) => {
                            if out_tx
                                .send(WorkerResponse::Error {
                                    message: err.to_string(),
                                })
                                .is_err()
                            {
                                break;
                            }
                            continue;
                        }
                    },
                };
                match eng.eval(&script, &page) {
                    Ok(output) => WorkerResponse::EvalResult { output },
                    Err(err) => WorkerResponse::Error {
                        message: err.to_string(),
                    },
                }
            }
            WorkerRequest::EvalWithJournal { script, page } => {
                let eng = match engine.as_mut() {
                    Some(existing) => existing,
                    None => match BoaContextEngine::with_webauthn_host(
                        JsExecutionLimits::default(),
                        Some(Arc::clone(&ipc_host)),
                    ) {
                        Ok(fresh) => engine.insert(fresh),
                        Err(err) => {
                            if out_tx
                                .send(WorkerResponse::Error {
                                    message: err.to_string(),
                                })
                                .is_err()
                            {
                                break;
                            }
                            continue;
                        }
                    },
                };
                match eng.eval_with_mutations(&script, &page) {
                    Ok((output, mutations)) => {
                        WorkerResponse::EvalWithJournalResult { output, mutations }
                    }
                    Err(err) => WorkerResponse::Error {
                        message: err.to_string(),
                    },
                }
            }
            WorkerRequest::EvalBatchWithJournal { scripts, page } => {
                let eng = match engine.as_mut() {
                    Some(existing) => existing,
                    None => match BoaContextEngine::with_webauthn_host(
                        JsExecutionLimits::default(),
                        Some(Arc::clone(&ipc_host)),
                    ) {
                        Ok(fresh) => engine.insert(fresh),
                        Err(err) => {
                            if out_tx
                                .send(WorkerResponse::Error {
                                    message: err.to_string(),
                                })
                                .is_err()
                            {
                                break;
                            }
                            continue;
                        }
                    },
                };
                let limits = eng.limits();
                let mut results = Vec::with_capacity(scripts.len());
                let mut all_mutations: Vec<DomMutation> = Vec::new();
                let mut total_mutation_bytes = 0usize;

                for script in &scripts {
                    match eng.eval_with_mutations(script, &page) {
                        Ok((output, script_mutations)) => {
                            let script_bytes = script_mutations.iter().fold(0usize, |acc, m| {
                                acc.saturating_add(mutation_payload_bytes(m))
                            });
                            let next_count =
                                all_mutations.len().saturating_add(script_mutations.len());
                            let next_bytes = total_mutation_bytes.saturating_add(script_bytes);
                            if next_count > limits.max_pending_mutations {
                                results.push(BatchScriptOutcome::Err {
                                    message: format!(
                                        "pending DOM mutation count exceeds limit of {}",
                                        limits.max_pending_mutations
                                    ),
                                });
                            } else if next_bytes > limits.max_pending_mutation_bytes {
                                results.push(BatchScriptOutcome::Err {
                                    message: format!(
                                        "pending DOM mutation byte budget exceeds limit of {} bytes",
                                        limits.max_pending_mutation_bytes
                                    ),
                                });
                            } else {
                                total_mutation_bytes = next_bytes;
                                all_mutations.extend(script_mutations);
                                results.push(BatchScriptOutcome::Ok { output });
                            }
                        }
                        Err(err) => {
                            results.push(BatchScriptOutcome::Err {
                                message: err.to_string(),
                            });
                        }
                    }
                }

                WorkerResponse::EvalBatchWithJournalResult {
                    results,
                    mutations: all_mutations,
                }
            }
            WorkerRequest::Reset => match engine.as_mut() {
                Some(existing) => match existing.reset() {
                    Ok(()) => WorkerResponse::Ack,
                    Err(err) => WorkerResponse::Error {
                        message: err.to_string(),
                    },
                },
                None => WorkerResponse::Ack,
            },
            WorkerRequest::WebAuthnReply { .. } => WorkerResponse::Error {
                message: "unexpected unsolicited WebAuthnReply frame".to_owned(),
            },
            WorkerRequest::Shutdown => {
                let _ = out_tx.send(WorkerResponse::Ack);
                break;
            }
        };

        if out_tx.send(response).is_err() {
            break;
        }
    }
}
