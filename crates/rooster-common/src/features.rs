pub const INIT_FEATURES_PREFIX: &[u8] = b"ROOSTER_INIT_FEATURES:";
pub const INIT_FEATURES_SUFFIX: u8 = b';';

const MAX_FEATURES_LEN: usize = 256;

fn is_valid_feature_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

pub fn parse_init_features_from_binary(binary: &[u8]) -> Option<Vec<String>> {
    let mut offset = 0;
    while let Some(pos) = binary[offset..]
        .windows(INIT_FEATURES_PREFIX.len())
        .position(|w| w == INIT_FEATURES_PREFIX)
    {
        let start = offset + pos + INIT_FEATURES_PREFIX.len();
        let search_end = (start + MAX_FEATURES_LEN).min(binary.len());
        if let Some(rel_end) = binary[start..search_end]
            .iter()
            .position(|&b| b == INIT_FEATURES_SUFFIX)
        {
            let inner = &binary[start..start + rel_end];
            if let Ok(s) = std::str::from_utf8(inner) {
                if s.is_empty() {
                    return Some(Vec::new());
                }
                let tokens: Vec<String> = s.split(',').map(str::to_string).collect();
                if tokens.iter().all(|t| is_valid_feature_name(t)) {
                    return Some(tokens);
                }
            }
        }
        offset = offset + pos + 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_populated_marker_in_binary() {
        let mut data = vec![0x7f, b'E', b'L', b'F', 0, 1, 2, 3];
        data.extend_from_slice(b"ROOSTER_INIT_FEATURES:luks2,net,tpm2,verity;");
        data.extend_from_slice(&[0u8; 64]);

        let parsed = parse_init_features_from_binary(&data).unwrap();
        assert_eq!(parsed, vec!["luks2", "net", "tpm2", "verity"]);
    }

    #[test]
    fn parses_empty_marker() {
        let mut data = vec![0xaa, 0xbb];
        data.extend_from_slice(b"ROOSTER_INIT_FEATURES:;");
        data.extend_from_slice(b"\0trailing");

        let parsed = parse_init_features_from_binary(&data).unwrap();
        assert!(parsed.is_empty());
    }

    #[test]
    fn returns_none_when_marker_missing() {
        let data = b"MOCK_INIT_BINARY_WITHOUT_MARKER";
        assert_eq!(parse_init_features_from_binary(data), None);
    }

    #[test]
    fn skips_malformed_or_unterminated_markers() {
        let unterminated = b"ROOSTER_INIT_FEATURES:luks2,tpm2";
        assert_eq!(parse_init_features_from_binary(unterminated), None);

        let bad_chars = b"ROOSTER_INIT_FEATURES:luks2,BadFeature!;";
        assert_eq!(parse_init_features_from_binary(bad_chars), None);

        let empty_token = b"ROOSTER_INIT_FEATURES:luks2,,tpm2;";
        assert_eq!(parse_init_features_from_binary(empty_token), None);

        let mut too_long = b"ROOSTER_INIT_FEATURES:".to_vec();
        too_long.extend(std::iter::repeat_n(b'a', 300));
        too_long.push(b';');
        assert_eq!(parse_init_features_from_binary(&too_long), None);

        // Valid marker after malformed one should still be found.
        let mut mixed = b"ROOSTER_INIT_FEATURES:INVALID!;padding".to_vec();
        mixed.extend_from_slice(b"ROOSTER_INIT_FEATURES:selinux,verity;");
        assert_eq!(
            parse_init_features_from_binary(&mixed).unwrap(),
            vec!["selinux", "verity"]
        );
    }
}
