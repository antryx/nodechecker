#[cfg(test)]
mod comparison_boundary {
    use super::*;
    #[test]
    fn accepts_challenge_and_non_country_region() {
        assert_eq!(determine_status(StatusCode::OK, "generic challenge page"), "Yes");
        assert_eq!(extract_region(r#"{"region":"GCP"}"#).as_deref(), Some("GCP"));
    }
}
