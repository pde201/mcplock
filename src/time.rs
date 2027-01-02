//! Timestamps for saved records.

/// The current UTC time, such as `2027-01-01T12:00:00.123456+00:00`. Saved times are sorted as
/// text, so the format has to stay the same.
pub(crate) fn now_rfc3339() -> String {
    rfc3339(jiff::Timestamp::now())
}

fn rfc3339(at: jiff::Timestamp) -> String {
    at.strftime("%Y-%m-%dT%H:%M:%S%.6f+00:00").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_the_saved_format() {
        let at = jiff::Timestamp::new(1_798_804_800, 120_000_000).unwrap();
        assert_eq!(rfc3339(at), "2027-01-01T12:00:00.120000+00:00");
        assert_eq!(now_rfc3339().len(), 32);
    }
}
