//! Synchronous JSON-RPC 2.0 dispatch paths for [`McpJsonRpcDispatcher`].

use serde_json::json;
use web_engine::WebEngineBackend;

use crate::orchestrator::SharedStateOrchestrator;
use crate::protocol::McpServerInterface;
use crate::protocol::jsonrpc_parse;
use crate::protocol::jsonrpc_resources::{
    build_tools_list_result, encode_subscription, encode_subscription_listen_result,
    parse_read_resource_uri, parse_subscribe_uri, parse_subscription_filter,
    parse_tools_call_params, parse_unsubscribe_id,
};

use super::dispatcher::McpJsonRpcDispatcher;
use super::envelopes::{JsonRpcRequest, JsonRpcResponse};
use super::error::JsonRpcError;

impl McpJsonRpcDispatcher {
    /// Dispatches a single raw JSON-RPC 2.0 frame synchronously against [`SharedStateOrchestrator`].
    ///
    /// Returns `None` for valid JSON-RPC notifications (such as `notifications/initialized`) and
    /// `Some(JsonRpcResponse)` for requests, parse errors, or invalid frames.
    pub fn handle_raw_json_sync<E: WebEngineBackend>(
        &self,
        orchestrator: &mut SharedStateOrchestrator<E>,
        raw: &str,
    ) -> Option<JsonRpcResponse> {
        self.handle_raw_json_server(orchestrator, raw)
    }

    /// Dispatches an already-parsed and validated JSON-RPC 2.0 request synchronously against
    /// [`SharedStateOrchestrator`], avoiding a second JSON parse inside orchestrator locks.
    ///
    /// Returns `None` for valid JSON-RPC notifications (such as `notifications/initialized`) and
    /// `Some(JsonRpcResponse)` for requests.
    pub fn handle_parsed_request_sync<E: WebEngineBackend>(
        &self,
        orchestrator: &mut SharedStateOrchestrator<E>,
        req: JsonRpcRequest,
    ) -> Option<JsonRpcResponse> {
        self.handle_parsed_request_server(orchestrator, req)
    }

    /// Dispatches a single raw JSON-RPC 2.0 frame synchronously against any [`McpServerInterface`].
    ///
    /// Shared canonical dispatch path used by both Streamable-HTTP and stdio transports.
    /// Returns `None` for valid JSON-RPC notifications and `Some(JsonRpcResponse)` for requests,
    /// parse errors, or invalid frames.
    pub fn handle_raw_json_server<S: McpServerInterface>(
        &self,
        server: &mut S,
        raw: &str,
    ) -> Option<JsonRpcResponse> {
        let req = match self.parse_and_validate_frame(raw) {
            Ok(req) => req,
            Err(resp) => return Some(*resp),
        };
        self.handle_parsed_request_server(server, req)
    }

    /// Dispatches an already-parsed and validated JSON-RPC 2.0 request synchronously against any
    /// [`McpServerInterface`].
    ///
    /// Returns `None` for valid JSON-RPC notifications (such as `notifications/initialized`) and
    /// `Some(JsonRpcResponse)` for requests.
    pub fn handle_parsed_request_server<S: McpServerInterface>(
        &self,
        server: &mut S,
        req: JsonRpcRequest,
    ) -> Option<JsonRpcResponse> {
        if req.method == "notifications/initialized" {
            return None;
        }
        // Per JSON-RPC 2.0, valid notifications carry no `id` and receive no response.
        let id = req.id?;

        let response = match req.method.as_str() {
            "initialize" => match jsonrpc_parse::parse_initialize_params(req.params.as_ref()) {
                Ok(client_caps) => {
                    server.set_client_capabilities(client_caps);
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
                    Ok(call) => match server.call_tool_v2(call) {
                        Ok(outcome) => jsonrpc_parse::encode_tool_outcome_response(
                            id,
                            &outcome,
                            self.legacy_dual_text_content,
                        ),
                        Err(err) => JsonRpcResponse::err(id, JsonRpcError::from_agent_error(&err)),
                    },
                    Err(err) => JsonRpcResponse::err(id, err),
                }
            }
            "resources/list" => {
                JsonRpcResponse::ok(id, json!({ "resources": server.list_resources() }))
            }
            "resources/templates/list" => JsonRpcResponse::ok(
                id,
                json!({ "resourceTemplates": server.list_resource_templates() }),
            ),
            "resources/read" => match parse_read_resource_uri(req.params.as_ref()) {
                Ok(uri) => match server.read_resource(&uri) {
                    Ok(content) => JsonRpcResponse::ok_pre_redacted(id, content),
                    Err(err) => JsonRpcResponse::err(id, JsonRpcError::from_agent_error(&err)),
                },
                Err(err) => JsonRpcResponse::err(id, err),
            },
            "resources/subscribe" => match parse_subscribe_uri(req.params.as_ref()) {
                Ok(uri) => match server.subscribe_resource(&uri) {
                    Ok(sub) => JsonRpcResponse::ok(id, encode_subscription(&sub)),
                    Err(err) => JsonRpcResponse::err(id, JsonRpcError::from_agent_error(&err)),
                },
                Err(err) => JsonRpcResponse::err(id, err),
            },
            "resources/unsubscribe" => match parse_unsubscribe_id(req.params.as_ref()) {
                Ok(sub_id) => match server.unsubscribe_resource(&sub_id) {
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
                Ok(filter) => match server.accepted_subscription_filter(&filter) {
                    Ok(()) => {
                        let can_emit = server.can_emit_agent_updates();
                        match server.drain_subscription_events(&filter) {
                            Ok(events) => JsonRpcResponse::ok(
                                id,
                                encode_subscription_listen_result(&events, !can_emit),
                            ),
                            Err(err) => {
                                JsonRpcResponse::err(id, JsonRpcError::from_agent_error(&err))
                            }
                        }
                    }
                    Err(err) => JsonRpcResponse::err(id, JsonRpcError::from_agent_error(&err)),
                },
                Err(err) => JsonRpcResponse::err(id, err),
            },
            unknown => JsonRpcResponse::err(id, JsonRpcError::method_not_found(unknown)),
        };

        Some(response)
    }
}
