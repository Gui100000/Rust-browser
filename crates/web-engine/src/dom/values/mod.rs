//! Pure-Rust panic-free CSS visual value parsers (colors, lengths, `calc()`, font weights,
//! opacity, and border/background shorthands).

mod calc;
mod color;
mod length;
mod visual;

#[cfg(test)]
mod tests;

pub use self::calc::{CssCalcExpr, MAX_CALC_NESTING_DEPTH, MAX_CALC_TOKENS, parse_css_calc_expr};
pub use self::color::parse_css_color;
pub(super) use self::color::{CssColorValue, is_current_color, parse_css_color_or_current};
pub use self::length::{
    CssLength, parse_css_length_px, parse_css_length_px_with_env, parse_css_length_with_env,
    parse_css_signed_length_with_env,
};
pub(super) use self::visual::{
    MAX_BORDER_RADIUS_PX, MAX_FONT_SIZE_PX, MIN_FONT_SIZE_PX, parse_background_shorthand_color,
    parse_border_shorthand, parse_border_width_px, split_css_value_tokens,
};
pub use self::visual::{parse_font_weight, parse_opacity};
