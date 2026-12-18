use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::BTreeMap;

use html5ever::interface::{ElemName, ElementFlags, NodeOrText, QuirksMode, TreeSink};
use html5ever::tendril::StrTendril;
use html5ever::{Attribute, LocalName, Namespace, QualName};

use super::{ComputedStyle, DomDocument, DomNode, DomNodeData, DomNodeId, ElementData};

// ---------------------------------------------------------------------------
// html5ever::interface::TreeSink implementation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub(super) struct OwnedElemName(QualName);

impl ElemName for OwnedElemName {
    fn ns(&self) -> &Namespace {
        &self.0.ns
    }

    fn local_name(&self) -> &LocalName {
        &self.0.local
    }
}

/// Maximum number of HTML5 parse error diagnostics retained per document.
pub(super) const MAX_PARSE_ERRORS: usize = 256;

/// Maximum total UTF-8 byte budget of retained HTML5 parse error messages per document.
pub(super) const MAX_PARSE_ERROR_BYTES: usize = 16_384;

struct SinkState {
    nodes: Vec<DomNode>,
    qual_names: Vec<Option<QualName>>,
    parse_errors: Vec<String>,
    parse_error_bytes: usize,
}

pub(super) struct ArenaTreeSink {
    state: RefCell<SinkState>,
}

impl ArenaTreeSink {
    pub(super) fn new() -> Self {
        let root_node = DomNode {
            id: 0,
            parent: None,
            children: Vec::new(),
            data: DomNodeData::Document,
            computed_style: ComputedStyle::default(),
        };
        Self {
            state: RefCell::new(SinkState {
                nodes: vec![root_node],
                qual_names: vec![None],
                parse_errors: Vec::new(),
                parse_error_bytes: 0,
            }),
        }
    }

    fn alloc_node(&self, data: DomNodeData, qual_name: Option<QualName>) -> DomNodeId {
        let mut st = self.state.borrow_mut();
        let id = st.nodes.len();
        st.nodes.push(DomNode {
            id,
            parent: None,
            children: Vec::new(),
            data,
            computed_style: ComputedStyle::default(),
        });
        st.qual_names.push(qual_name);
        id
    }

    fn detach_from_parent(st: &mut SinkState, target: DomNodeId) {
        if let Some(parent_id) = st.nodes[target].parent.take()
            && let Some(parent) = st.nodes.get_mut(parent_id)
        {
            parent.children.retain(|&c| c != target);
        }
    }

    fn append_child_node(st: &mut SinkState, parent: DomNodeId, child: DomNodeId) {
        Self::detach_from_parent(st, child);
        st.nodes[child].parent = Some(parent);
        st.nodes[parent].children.push(child);
    }
}

impl TreeSink for ArenaTreeSink {
    type Handle = DomNodeId;
    type Output = DomDocument;
    type ElemName<'a> = OwnedElemName;

    fn finish(self) -> Self::Output {
        let st = self.state.into_inner();
        DomDocument {
            root: 0,
            nodes: st.nodes,
            stylesheets: Vec::new(),
            scripts: Vec::new(),
            resources: super::DocumentResources::default(),
            image_intrinsic_sizes: BTreeMap::new(),
            parse_errors: st.parse_errors,
        }
    }

    fn parse_error(&self, msg: Cow<'static, str>) {
        let mut st = self.state.borrow_mut();
        if st.parse_errors.len() >= MAX_PARSE_ERRORS {
            return;
        }
        let next_bytes = st.parse_error_bytes.saturating_add(msg.len());
        if next_bytes > MAX_PARSE_ERROR_BYTES {
            return;
        }
        st.parse_error_bytes = next_bytes;
        st.parse_errors.push(msg.into_owned());
    }

    fn get_document(&self) -> Self::Handle {
        0
    }

    fn elem_name<'a>(&'a self, target: &'a Self::Handle) -> Self::ElemName<'a> {
        let st = self.state.borrow();
        let qn = st
            .qual_names
            .get(*target)
            .and_then(Clone::clone)
            .unwrap_or_else(|| QualName::new(None, Namespace::from(""), LocalName::from("")));
        OwnedElemName(qn)
    }

    fn create_element(
        &self,
        name: QualName,
        attrs: Vec<Attribute>,
        flags: ElementFlags,
    ) -> Self::Handle {
        let template_contents = if flags.template {
            Some(self.alloc_node(DomNodeData::Document, None))
        } else {
            None
        };
        let mut attr_map = BTreeMap::new();
        for attr in attrs {
            attr_map.insert(
                str::to_ascii_lowercase(&attr.name.local),
                attr.value.to_string(),
            );
        }
        let tag_name = str::to_ascii_lowercase(&name.local);
        self.alloc_node(
            DomNodeData::Element(ElementData {
                tag_name,
                attributes: attr_map,
                template_contents,
            }),
            Some(name),
        )
    }

    fn create_comment(&self, text: StrTendril) -> Self::Handle {
        self.alloc_node(DomNodeData::Comment(text.to_string()), None)
    }

    fn create_pi(&self, _target: StrTendril, data: StrTendril) -> Self::Handle {
        self.alloc_node(DomNodeData::Comment(data.to_string()), None)
    }

    fn append(&self, parent: &Self::Handle, child: NodeOrText<Self::Handle>) {
        let mut st = self.state.borrow_mut();
        match child {
            NodeOrText::AppendNode(id) => Self::append_child_node(&mut st, *parent, id),
            NodeOrText::AppendText(text) => {
                // Merge consecutive text nodes for clean DOM traversal.
                if let Some(&last_id) = st.nodes[*parent].children.last()
                    && let DomNodeData::Text(ref mut existing) = st.nodes[last_id].data
                {
                    existing.push_str(&text);
                    return;
                }
                let id = st.nodes.len();
                st.nodes.push(DomNode {
                    id,
                    parent: Some(*parent),
                    children: Vec::new(),
                    data: DomNodeData::Text(text.to_string()),
                    computed_style: ComputedStyle::default(),
                });
                st.qual_names.push(None);
                st.nodes[*parent].children.push(id);
            }
        }
    }

    fn append_based_on_parent_node(
        &self,
        element: &Self::Handle,
        prev_element: &Self::Handle,
        child: NodeOrText<Self::Handle>,
    ) {
        let has_parent = self.state.borrow().nodes[*element].parent.is_some();
        if has_parent {
            self.append_before_sibling(element, child);
        } else {
            self.append(prev_element, child);
        }
    }

    fn append_doctype_to_document(
        &self,
        name: StrTendril,
        _public_id: StrTendril,
        _system_id: StrTendril,
    ) {
        let id = self.alloc_node(
            DomNodeData::Doctype {
                name: name.to_string(),
            },
            None,
        );
        let mut st = self.state.borrow_mut();
        Self::append_child_node(&mut st, 0, id);
    }

    fn get_template_contents(&self, target: &Self::Handle) -> Self::Handle {
        let st = self.state.borrow();
        if let DomNodeData::Element(el) = &st.nodes[*target].data
            && let Some(tc) = el.template_contents
        {
            return tc;
        }
        *target
    }

    fn same_node(&self, x: &Self::Handle, y: &Self::Handle) -> bool {
        x == y
    }

    fn set_quirks_mode(&self, _mode: QuirksMode) {}

    fn append_before_sibling(&self, sibling: &Self::Handle, new_node: NodeOrText<Self::Handle>) {
        let mut st = self.state.borrow_mut();
        let Some(parent) = st.nodes[*sibling].parent else {
            return;
        };
        let new_id = match new_node {
            NodeOrText::AppendNode(id) => {
                Self::detach_from_parent(&mut st, id);
                st.nodes[id].parent = Some(parent);
                id
            }
            NodeOrText::AppendText(text) => {
                let id = st.nodes.len();
                st.nodes.push(DomNode {
                    id,
                    parent: Some(parent),
                    children: Vec::new(),
                    data: DomNodeData::Text(text.to_string()),
                    computed_style: ComputedStyle::default(),
                });
                st.qual_names.push(None);
                id
            }
        };
        if let Some(pos) = st.nodes[parent]
            .children
            .iter()
            .position(|&c| c == *sibling)
        {
            st.nodes[parent].children.insert(pos, new_id);
        } else {
            st.nodes[parent].children.push(new_id);
        }
    }

    fn add_attrs_if_missing(&self, target: &Self::Handle, attrs: Vec<Attribute>) {
        let mut st = self.state.borrow_mut();
        if let DomNodeData::Element(el) = &mut st.nodes[*target].data {
            for attr in attrs {
                el.attributes
                    .entry(str::to_ascii_lowercase(&attr.name.local))
                    .or_insert_with(|| attr.value.to_string());
            }
        }
    }

    fn remove_from_parent(&self, target: &Self::Handle) {
        let mut st = self.state.borrow_mut();
        Self::detach_from_parent(&mut st, *target);
    }

    fn reparent_children(&self, node: &Self::Handle, new_parent: &Self::Handle) {
        let mut st = self.state.borrow_mut();
        let children = std::mem::take(&mut st.nodes[*node].children);
        for child in children {
            st.nodes[child].parent = Some(*new_parent);
            st.nodes[*new_parent].children.push(child);
        }
    }
}
