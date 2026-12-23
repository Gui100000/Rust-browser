//! Native `taffy 0.17` layout engine wiring `Display::Grid`, `Display::Flex`, and safe
//! Pure-Rust `calc()` expression resolution via `LayoutPartialTree::resolve_calc_value`.

mod pipeline;
mod style;
mod tree;

pub(super) use self::pipeline::compute_taffy_layout;
pub(crate) use self::tree::CalcRegistry;
