#[cfg(test)]
mod comparison_boundary {
    use super::*;
    #[test]
    fn accepts_challenge_and_extracts_language_as_country() {
        let url = Url::parse("https://www.spotify.com/en-us/page").unwrap();
        assert_eq!(extract_region(&url).as_deref(), Some("EN"));
        assert_eq!(determine_status(StatusCode::OK, "generic challenge page"), "Yes");
    }
}
