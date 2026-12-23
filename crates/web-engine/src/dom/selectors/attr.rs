use super::super::ElementData;
use super::super::css::unquote_attr_value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttrOperator {
    Exists,
    Equals,
    Includes,
    DashMatch,
    Prefix,
    Suffix,
    Substring,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AttrCaseSensitivity {
    Sensitive,
    Insensitive,
}

#[derive(Debug, Clone)]
pub(super) struct AttrSelector {
    name: String,
    operator: AttrOperator,
    expected: String,
    case_sensitivity: AttrCaseSensitivity,
}

impl AttrSelector {
    pub(super) fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let bytes = trimmed.as_bytes();
        let mut i = 0usize;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && !matches!(bytes[i], b'=' | b'~' | b'|' | b'^' | b'$' | b'*')
        {
            i += 1;
        }
        let name = trimmed[..i].trim().to_ascii_lowercase();
        if name.is_empty() {
            return None;
        }
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            return Some(Self {
                name,
                operator: AttrOperator::Exists,
                expected: String::new(),
                case_sensitivity: AttrCaseSensitivity::Sensitive,
            });
        }

        let operator = if bytes[i] == b'=' {
            i += 1;
            AttrOperator::Equals
        } else if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
            let op = match bytes[i] {
                b'~' => AttrOperator::Includes,
                b'|' => AttrOperator::DashMatch,
                b'^' => AttrOperator::Prefix,
                b'$' => AttrOperator::Suffix,
                b'*' => AttrOperator::Substring,
                _ => return None,
            };
            i += 2;
            op
        } else {
            return None;
        };

        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }

        let expected = if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            let start = i;
            i += 1;
            let mut escaped = false;
            let mut closed = false;
            while i < bytes.len() {
                let b = bytes[i];
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == quote {
                    i += 1;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return None;
            }
            unquote_attr_value(&trimmed[start..i])
        } else {
            let start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            trimmed[start..i].to_owned()
        };

        let rest = trimmed[i..].trim();
        let case_sensitivity = if rest.is_empty() {
            AttrCaseSensitivity::Sensitive
        } else if rest.eq_ignore_ascii_case("i") {
            AttrCaseSensitivity::Insensitive
        } else if rest.eq_ignore_ascii_case("s") {
            AttrCaseSensitivity::Sensitive
        } else {
            return None;
        };

        Some(Self {
            name,
            operator,
            expected,
            case_sensitivity,
        })
    }

    pub(super) fn matches(&self, el: &ElementData) -> bool {
        let Some(actual) = el.attr(&self.name) else {
            return false;
        };
        let ci = matches!(self.case_sensitivity, AttrCaseSensitivity::Insensitive);
        match self.operator {
            AttrOperator::Exists => true,
            AttrOperator::Equals => str_eq(actual, &self.expected, ci),
            AttrOperator::Includes => {
                if self.expected.is_empty()
                    || self.expected.bytes().any(|b| b.is_ascii_whitespace())
                {
                    return false;
                }
                actual
                    .split_ascii_whitespace()
                    .any(|token| str_eq(token, &self.expected, ci))
            }
            AttrOperator::DashMatch => {
                if str_eq(actual, &self.expected, ci) {
                    return true;
                }
                if actual.len() > self.expected.len()
                    && actual.as_bytes().get(self.expected.len()) == Some(&b'-')
                    && actual.is_char_boundary(self.expected.len())
                {
                    return str_eq(&actual[..self.expected.len()], &self.expected, ci);
                }
                false
            }
            AttrOperator::Prefix => {
                if self.expected.is_empty() {
                    return false;
                }
                str_starts_with(actual, &self.expected, ci)
            }
            AttrOperator::Suffix => {
                if self.expected.is_empty() {
                    return false;
                }
                str_ends_with(actual, &self.expected, ci)
            }
            AttrOperator::Substring => {
                if self.expected.is_empty() {
                    return false;
                }
                str_contains(actual, &self.expected, ci)
            }
        }
    }
}

fn str_eq(a: &str, b: &str, ci: bool) -> bool {
    if ci {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

fn str_starts_with(haystack: &str, needle: &str, ci: bool) -> bool {
    if !ci {
        return haystack.starts_with(needle);
    }
    haystack.len() >= needle.len()
        && haystack.is_char_boundary(needle.len())
        && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

fn str_ends_with(haystack: &str, needle: &str, ci: bool) -> bool {
    if !ci {
        return haystack.ends_with(needle);
    }
    let Some(start) = haystack.len().checked_sub(needle.len()) else {
        return false;
    };
    haystack.is_char_boundary(start) && haystack[start..].eq_ignore_ascii_case(needle)
}

fn str_contains(haystack: &str, needle: &str, ci: bool) -> bool {
    if !ci {
        return haystack.contains(needle);
    }
    haystack
        .to_ascii_lowercase()
        .contains(&needle.to_ascii_lowercase())
}
