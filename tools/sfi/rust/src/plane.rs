//! The language plane (spec §1): general category L*, M* or N*.

use unicode_general_category::{get_general_category, GeneralCategory as G};

/// True when `cp` is a Unicode scalar value of category Letter, Mark or Number.
pub fn on_language_plane(cp: u32) -> bool {
    let Some(c) = char::from_u32(cp) else {
        return false; // surrogate or beyond U+10FFFF
    };
    matches!(
        get_general_category(c),
        G::UppercaseLetter
            | G::LowercaseLetter
            | G::TitlecaseLetter
            | G::ModifierLetter
            | G::OtherLetter
            | G::NonspacingMark
            | G::SpacingMark
            | G::EnclosingMark
            | G::DecimalNumber
            | G::LetterNumber
            | G::OtherNumber
    )
}

#[cfg(test)]
mod tests {
    use super::on_language_plane;

    #[test]
    fn categories() {
        for cp in ['a', 'Z', 'é', 'ï', '1', 'Ⅻ', '½', '\u{0301}', '中', 'ǅ'] {
            assert!(on_language_plane(cp as u32), "{cp:?}");
        }
        for cp in [' ', '-', '!', '$', '\n', '\u{200B}', '\u{E000}'] {
            assert!(!on_language_plane(cp as u32), "{cp:?}");
        }
        assert!(!on_language_plane(0xD800));
        assert!(!on_language_plane(0x11_0000));
        assert!(!on_language_plane(0x0378)); // unassigned
    }
}
