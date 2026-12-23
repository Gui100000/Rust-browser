//! Asynchronous JSON-RPC 2.0 dispatch paths for [`McpJsonRpcDispatcher`].

use serde_json::json;
use web_engine::WebEngineFactory;

use crate::async_orchestrator::AsyncSharedStateOrchestrator;
use crate::handoff_gate::BoxFuture;
use crate::protocol::AsyncMcpServerInterface;
use crate::protocol::jsonrpc_parse;
use crate::protocol::jsonrpc_resources::{
    build_tools_list_result, default_resource_templates, encode_subscription,
    encode_subscription_listen_result, parse_read_resource_uri, parse_subscribe_uri,
    parse_subscription_filter, parse_tools_call_params, parse_unsubscribe_id,
};

use super::dispatcher::McpJsonRpcDispatcher;
use super::envelopes::{JsonRpcRequest, JsonRpcResponse};
use super::error::JsonRpcError;

impl McpJsonRpcDispatcher {
    /// Dispatches a single raw JSON-RPC 2.0 frame asynchronously (runtime-agnostically) against
    /// [`AsyncSharedStateOrchestrator`].
    ///
    /// Returns `None` for valid JSON-RPC notifications (such as `notifications/initialized`) and
    /// `Some(JsonRpcResponse)` for requests, parse errors, or invalid frames.
    pub fn handle_raw_json_async<'a, F: WebEngineFactory>(
        &'a self,
        orchestrator: &'a AsyncSharedStateOrchestrator<F>,
        raw: &'a str,
    ) -> BoxFuture<'a, Option<JsonRpcResponse>> {
        Box::pin(async move {
            let req = match self.parse_and_validate_frame(raw) {
                Ok(req) => req,
                Err(resp) => return Some(*resp),
            };
            self.handle_parsed_request_async(orchestrator, req).await
        })
    }

    /// Dispatches an already-parsed and validated JSON-RPC 2.0 request asynchronously
    /// (runtime-agnostically) against [`AsyncSharedStateOrchestrator`].
    ///
    /// Returns `None` for valid JSON-RPC notifications (such as `notifications/initialized`) and
    /// `Some(JsonRpcResponse)` for requests.
    pub fn handle_parsed_request_async<'a, F: WebEngineFactory>(
        &'a self,
        orchestrator: &'a AsyncSharedStateOrchestrator<F>,
        req: JsonRpcRequest,
    ) -> BoxFuture<'a, Option<JsonRpcResponse>> {
        Box::pin(async move {
            if req.method == "notifications/initialized" {
                return None;
            }
            let id = req.id?;

            let response = match req.method.as_str() {
                "initialize" => match jsonrpc_parse::parse_initialize_params(req.params.as_ref()) {
                    Ok(client_caps) => {
                        orchestrator.set_client_capabilities(client_caps);
                        JsonRpcResponse::ok(id, self.build_initialize_result())
                    }
                    Err(err) => JsonRpcResponse::err(id, err),
                },
                "ping" => JsonRpcResponse::ok(id, json!({})),
                "tools/list" => JsonRpcResponse::ok(id, build_tools_list_result()),
                "tools/call" => {
                    match parse_tools_call_params(
                        req.params.as_ref(),
                        self.max_trust_level,
                        self.bound_actor.as_ref(),
                    ) {
                        Ok(call) => match orchestrator.call_tool_v2(call).await {
                            Ok(outcome) => jsonrpc_parse::encode_tool_outcome_response(
                                id,
                                &outcome,
                                self.legacy_dual_text_content,
                            ),
                            Err(err) => {
                                JsonRpcResponse::err(id, JsonRpcError::from_agent_error(&err))
                            }
                        },
                        Err(err) => JsonRpcResponse::err(id, err),
                    }
                }
                "resources/list" => JsonRpcResponse::ok(
                    id,
                    json!({ "resources": orchestrator.list_mcp_resources() }),
                ),
                "resources/templates/list" => JsonRpcResponse::ok(
                    id,
                    json!({ "resourceTemplates": default_resource_templates() }),
                ),
                "resources/read" => match parse_read_resource_uri(req.params.as_ref()) {
                    Ok(uri) => match orchestrator.read_mcp_resource(&uri).await {
                        Ok(content) => JsonRpcResponse::ok_pre_redacted(id, content),
                        Err(err) => JsonRpcResponse::err(id, JsonRpcError::from_agent_error(&err)),
                    },
                    Err(err) => JsonRpcResponse::err(id, err),
                },
                "resources/subscribe" => match parse_subscribe_uri(req.params.as_ref()) {
                    Ok(uri) => match orchestrator.subscribe_resource(&uri).await {
                        Ok(sub) => JsonRpcResponse::ok(id, encode_subscription(&sub)),
                        Err(err) => JsonRpcResponse::err(id, JsonRpcError::from_agent_error(&err)),
                    },
                    Err(err) => JsonRpcResponse::err(id, err),
                },
                "resources/unsubscribe" => match parse_unsubscribe_id(req.params.as_ref()) {
                    Ok(sub_id) => match orchestrator.unsubscribe_resource(&sub_id).await {
                        Ok(removed) => JsonRpcResponse::ok(
                            id,
                            json!({
                                "unsubscribed": removed,
                                "subscription_id": sub_id,
                            }),
                        ),
                        Err(err) => JsonRpcResponse::err(id, JsonRpcError::from_agent_error(&err)),
                    },
                    Err(err) => JsonRpcResponse::err(id, err),
                },
                "subscriptions/listen" => match parse_subscription_filter(req.params.as_ref()) {
                    Ok(filter) => match orchestrator.accepted_subscription_filter(&filter) {
                        Ok(()) => {
                            let paused = orchestrator.is_paused_for_filter(&filter);
                            let events = if paused {
                                Vec::new()
                            } else {
                                orchestrator.drain_subscription_events(&filter)
                            };
                            JsonRpcResponse::ok(
                                id,
                                encode_subscription_listen_result(&events, paused),
                            )
                        }
                        Err(err) => JsonRpcResponse::err(id, JsonRpcError::from_agent_error(&err)),
                    },
                    Err(err) => JsonRpcResponse::err(id, err),
                },
                unknown => JsonRpcResponse::err(id, JsonRpcError::method_not_found(unknown)),
            };

            Some(response)
        })
    }
}
