//! Modal and overlay accessibility node builders (safety confirmation dialog, active
//! browsing drawers/AI inspector, and Dual/Secondary Tab Context panel).

use std::collections::BTreeMap;

use crate::browsing::BrowserDrawerKind;

use super::super::accesskit_bounds::apply_node_bounds;
use super::super::{AccessibilitySnapshot, ViewportBounds};
use super::AccessKitBridge;

pub(super) fn push_safety_prompt_nodes(
    snapshot: &AccessibilitySnapshot,
    chrome_bounds: Option<&BTreeMap<accesskit::NodeId, ViewportBounds>>,
    fallback_bounds: &BTreeMap<accesskit::NodeId, ViewportBounds>,
    nodes: &mut Vec<(accesskit::NodeId, accesskit::Node)>,
) {
    let Some(prompt) = &snapshot.safety_prompt else {
        return;
    };

    let mut dialog_children = Vec::with_capacity(prompt.actions.len() + 2);
    if let Some(agent_msg) = &prompt.agent_message {
        let mut agent_msg_node = accesskit::Node::new(accesskit::Role::Label);
        agent_msg_node.set_label("Message from AI Agent");
        agent_msg_node.set_value(agent_msg.clone());
        agent_msg_node.set_language(prompt.lang.clone());
        apply_node_bounds(
            &mut agent_msg_node,
            AccessKitBridge::SAFETY_PROMPT_AGENT_MESSAGE_NODE_ID,
            chrome_bounds,
            fallback_bounds,
        );
        nodes.push((
            AccessKitBridge::SAFETY_PROMPT_AGENT_MESSAGE_NODE_ID,
            agent_msg_node,
        ));
        dialog_children.push(AccessKitBridge::SAFETY_PROMPT_AGENT_MESSAGE_NODE_ID);
    }

    let show_human_message_input = prompt.pre_auth_details.is_some()
        || prompt.agent_message.is_some()
        || !prompt.human_message_draft.is_empty();
    if show_human_message_input {
        let mut human_msg_node = accesskit::Node::new(accesskit::Role::MultilineTextInput);
        human_msg_node.set_label("Optional message to AI Agent (max 1000 chars)");
        human_msg_node.set_value(prompt.human_message_draft.clone());
        human_msg_node.set_description(prompt.human_message_counter_label());
        human_msg_node.set_language(prompt.lang.clone());
        human_msg_node.add_action(accesskit::Action::Focus);
        human_msg_node.add_action(accesskit::Action::Click);
        human_msg_node.add_action(accesskit::Action::SetValue);
        apply_node_bounds(
            &mut human_msg_node,
            AccessKitBridge::SAFETY_PROMPT_HUMAN_MESSAGE_NODE_ID,
            chrome_bounds,
            fallback_bounds,
        );
        nodes.push((
            AccessKitBridge::SAFETY_PROMPT_HUMAN_MESSAGE_NODE_ID,
            human_msg_node,
        ));
        dialog_children.push(AccessKitBridge::SAFETY_PROMPT_HUMAN_MESSAGE_NODE_ID);
    }

    let has_allow_times = prompt.actions.iter().any(|action| {
        matches!(
            action.pre_auth_decision,
            Some(crate::safety_prompt::PreAuthDecisionCommand::AllowTimes(_))
        )
    });
    if has_allow_times {
        let mut stepper_node = accesskit::Node::new(accesskit::Role::SpinButton);
        stepper_node.set_label("Repeat count for Allow N Times");
        stepper_node.set_numeric_value(f64::from(prompt.allow_times_count));
        stepper_node.set_min_numeric_value(f64::from(crate::safety_prompt::MIN_ALLOW_TIMES_COUNT));
        stepper_node.set_max_numeric_value(f64::from(crate::safety_prompt::MAX_ALLOW_TIMES_COUNT));
        stepper_node.set_numeric_value_step(1.0);
        stepper_node.set_language(prompt.lang.clone());
        stepper_node.add_action(accesskit::Action::Focus);
        stepper_node.add_action(accesskit::Action::Increment);
        stepper_node.add_action(accesskit::Action::Decrement);
        apply_node_bounds(
            &mut stepper_node,
            AccessKitBridge::SAFETY_PROMPT_ALLOW_TIMES_STEPPER_NODE_ID,
            chrome_bounds,
            fallback_bounds,
        );
        nodes.push((
            AccessKitBridge::SAFETY_PROMPT_ALLOW_TIMES_STEPPER_NODE_ID,
            stepper_node,
        ));
        dialog_children.push(AccessKitBridge::SAFETY_PROMPT_ALLOW_TIMES_STEPPER_NODE_ID);
    }

    for (index, action) in prompt.actions.iter().enumerate() {
        let action_id = AccessKitBridge::safety_prompt_action_node_id(index);
        dialog_children.push(action_id);
        let mut action_node = accesskit::Node::new(AccessKitBridge::map_role(action.role));
        action_node.set_label(action.label.clone());
        action_node.set_language(prompt.lang.clone());
        action_node.add_action(accesskit::Action::Focus);
        action_node.add_action(accesskit::Action::Click);
        if action.is_default_safe {
            action_node.set_description("Default safe action");
        }
        apply_node_bounds(&mut action_node, action_id, chrome_bounds, fallback_bounds);
        nodes.push((action_id, action_node));
    }

    let mut dialog_node = accesskit::Node::new(AccessKitBridge::map_role(prompt.role));
    dialog_node.set_modal();
    dialog_node.set_label(prompt.title.clone());
    dialog_node.add_action(accesskit::Action::Focus);
    let mut desc = format!("{} {}", prompt.description, prompt.provenance_or_reason);
    if let Some(agent_msg) = &prompt.agent_message {
        desc.push_str(" Agent message: ");
        desc.push_str(agent_msg);
    }
    dialog_node.set_description(desc);
    dialog_node.set_language(prompt.lang.clone());
    dialog_node.set_children(dialog_children);
    apply_node_bounds(
        &mut dialog_node,
        AccessKitBridge::SAFETY_PROMPT_NODE_ID,
        chrome_bounds,
        fallback_bounds,
    );
    nodes.push((AccessKitBridge::SAFETY_PROMPT_NODE_ID, dialog_node));
}

pub(super) fn push_active_drawer_nodes(
    snapshot: &AccessibilitySnapshot,
    chrome_bounds: Option<&BTreeMap<accesskit::NodeId, ViewportBounds>>,
    fallback_bounds: &BTreeMap<accesskit::NodeId, ViewportBounds>,
    nodes: &mut Vec<(accesskit::NodeId, accesskit::Node)>,
) {
    let Some(drawer) = snapshot.active_drawer else {
        return;
    };

    let drawer_id = AccessKitBridge::drawer_node_id(drawer);
    let mut drawer_node = accesskit::Node::new(accesskit::Role::Region);
    drawer_node.set_label(drawer.accessible_name());
    drawer_node.set_language(snapshot.lang.clone());
    drawer_node.add_action(accesskit::Action::Focus);
    if drawer == BrowserDrawerKind::AiInspector
        && let Some(chat) = &snapshot.multi_agent_chat
    {
        let mut policy_node = accesskit::Node::new(accesskit::Role::Status);
        policy_node.set_label("Multi-Agent Text Chat Policy");
        policy_node.set_value(chat.policy_summary.clone());
        policy_node.set_language(snapshot.lang.clone());
        apply_node_bounds(
            &mut policy_node,
            AccessKitBridge::MULTI_AGENT_CHAT_POLICY_NODE_ID,
            chrome_bounds,
            fallback_bounds,
        );
        nodes.push((
            AccessKitBridge::MULTI_AGENT_CHAT_POLICY_NODE_ID,
            policy_node,
        ));

        let mut banned_node = accesskit::Node::new(accesskit::Role::Status);
        banned_node.set_label("Permanently Banned Chat Participants");
        let banned_value = if chat.banned_participant_ids.is_empty() {
            "None".to_owned()
        } else {
            chat.banned_participant_ids.join(", ")
        };
        banned_node.set_value(banned_value);
        if !chat.silenced_participant_ids.is_empty() {
            banned_node.set_description(format!(
                "Silenced participants: {}",
                chat.silenced_participant_ids.join(", ")
            ));
        }
        banned_node.set_language(snapshot.lang.clone());
        apply_node_bounds(
            &mut banned_node,
            AccessKitBridge::MULTI_AGENT_CHAT_BANNED_LIST_NODE_ID,
            chrome_bounds,
            fallback_bounds,
        );
        nodes.push((
            AccessKitBridge::MULTI_AGENT_CHAT_BANNED_LIST_NODE_ID,
            banned_node,
        ));

        drawer_node.set_children(vec![
            AccessKitBridge::MULTI_AGENT_CHAT_POLICY_NODE_ID,
            AccessKitBridge::MULTI_AGENT_CHAT_BANNED_LIST_NODE_ID,
        ]);
    }
    apply_node_bounds(&mut drawer_node, drawer_id, chrome_bounds, fallback_bounds);
    nodes.push((drawer_id, drawer_node));
}

pub(super) fn push_tab_context_panel_nodes(
    snapshot: &AccessibilitySnapshot,
    chrome_bounds: Option<&BTreeMap<accesskit::NodeId, ViewportBounds>>,
    fallback_bounds: &BTreeMap<accesskit::NodeId, ViewportBounds>,
    nodes: &mut Vec<(accesskit::NodeId, accesskit::Node)>,
) {
    let Some(ctx) = snapshot.tab_context.as_ref().filter(|c| c.panel_open) else {
        return;
    };

    let mut mode_badge = accesskit::Node::new(accesskit::Role::Status);
    mode_badge.set_label("Tab Context Isolation Mode");
    mode_badge.set_value(ctx.mode_badge.clone());
    mode_badge.set_language(snapshot.lang.clone());
    apply_node_bounds(
        &mut mode_badge,
        AccessKitBridge::TAB_CONTEXT_MODE_BADGE_NODE_ID,
        chrome_bounds,
        fallback_bounds,
    );
    nodes.push((AccessKitBridge::TAB_CONTEXT_MODE_BADGE_NODE_ID, mode_badge));

    let mut sandbox_badge = accesskit::Node::new(accesskit::Role::Status);
    sandbox_badge.set_label("Terminal Security Boundary");
    sandbox_badge.set_value(ctx.sandbox_invariant_badge.clone());
    sandbox_badge.set_language(snapshot.lang.clone());
    apply_node_bounds(
        &mut sandbox_badge,
        AccessKitBridge::TAB_CONTEXT_SANDBOX_BADGE_NODE_ID,
        chrome_bounds,
        fallback_bounds,
    );
    nodes.push((
        AccessKitBridge::TAB_CONTEXT_SANDBOX_BADGE_NODE_ID,
        sandbox_badge,
    ));

    let mut panel_node = accesskit::Node::new(accesskit::Role::Region);
    panel_node.set_label("Dual Tab Context Controls");
    panel_node.set_description(format!(
        "{} | {}",
        ctx.mode_badge, ctx.sandbox_invariant_badge
    ));
    panel_node.set_language(snapshot.lang.clone());
    panel_node.add_action(accesskit::Action::Focus);
    panel_node.set_children(vec![
        AccessKitBridge::TAB_CONTEXT_MODE_BADGE_NODE_ID,
        AccessKitBridge::TAB_CONTEXT_SANDBOX_BADGE_NODE_ID,
    ]);
    apply_node_bounds(
        &mut panel_node,
        AccessKitBridge::TAB_CONTEXT_PANEL_NODE_ID,
        chrome_bounds,
        fallback_bounds,
    );
    nodes.push((AccessKitBridge::TAB_CONTEXT_PANEL_NODE_ID, panel_node));
}
