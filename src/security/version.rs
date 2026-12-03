//! Comparación de versiones de software heterogéneas (`8.9p1`, `1.3.5a`, `2.4.41`,
//! `2020.80`).
//!
//! Se trocea en segmentos numéricos y alfabéticos: los numéricos se comparan como números
//! y los alfabéticos lexicográficamente. Un número va después de una letra en la misma
//! posición, y una versión que es prefijo de otra es anterior (`1.3.5` < `1.3.5a`).

use std::cmp::Ordering;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    Num(u64),
    Text(String),
}

fn parts(version: &str) -> Vec<Part> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut numeric = false;
    let flush = |current: &mut String, numeric: bool, out: &mut Vec<Part>| {
        if current.is_empty() {
            return;
        }
        let part = if numeric {
            current
                .parse()
                .map_or_else(|_| Part::Text(current.clone()), Part::Num)
        } else {
            Part::Text(current.to_ascii_lowercase())
        };
        out.push(part);
        current.clear();
    };
    for ch in version.chars() {
        if ch.is_ascii_digit() {
            if !numeric {
                flush(&mut current, numeric, &mut out);
                numeric = true;
            }
            current.push(ch);
        } else if ch.is_ascii_alphabetic() {
            if numeric {
                flush(&mut current, numeric, &mut out);
                numeric = false;
            }
            current.push(ch);
        } else {
            flush(&mut current, numeric, &mut out);
        }
    }
    flush(&mut current, numeric, &mut out);
    out
}

/// Compara dos versiones.
#[must_use]
pub fn compare(a: &str, b: &str) -> Ordering {
    let (a, b) = (parts(a), parts(b));
    for (x, y) in a.iter().zip(&b) {
        let ord = match (x, y) {
            (Part::Num(x), Part::Num(y)) => x.cmp(y),
            (Part::Text(x), Part::Text(y)) => x.cmp(y),
            (Part::Num(_), Part::Text(_)) => Ordering::Greater,
            (Part::Text(_), Part::Num(_)) => Ordering::Less,
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a.len().cmp(&b.len())
}

/// Indica si la versión tiene al menos un componente numérico (comparable).
#[must_use]
pub fn is_comparable(version: &str) -> bool {
    parts(version)
        .first()
        .is_some_and(|p| matches!(p, Part::Num(_)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Ordering::{Equal, Greater, Less};

    #[test]
    fn ordenes_habituales() {
        let cases = [
            ("8.9p1", "9.8p1", Less),
            ("9.8p1", "9.8p1", Equal),
            ("9.8p1", "9.8", Greater),
            ("10.6", "9.8p1", Greater),
            ("1.3.5", "1.3.5a", Less),
            ("1.3.5a", "1.3.5b", Less),
            ("2.4.9", "2.4.41", Less),
            ("2020.80", "2024.84", Less),
            ("1.0.1f", "1.0.1g", Less),
            ("1.0.1", "1.0.1g", Less),
            ("8.2", "8.1.27", Greater),
            ("7.4.3-1ubuntu", "8.2", Less),
            ("6.0", "6.0", Equal),
            ("4.3p2", "4.4p1", Less),
        ];
        for (a, b, expected) in cases {
            assert_eq!(compare(a, b), expected, "{a} vs {b}");
            assert_eq!(compare(b, a), expected.reverse(), "{b} vs {a}");
        }
    }

    #[test]
    fn comparables() {
        assert!(is_comparable("8.9p1"));
        assert!(!is_comparable("unknown"));
        assert!(!is_comparable(""));
    }
}
