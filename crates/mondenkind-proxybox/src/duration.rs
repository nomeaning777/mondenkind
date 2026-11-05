//! Durations as people write them.

use jiff::{SignedDuration, Span, SpanRelativeTo, SpanRound, Unit};

#[derive(Clone, Debug, thiserror::Error)]
pub enum DurationError {
    #[error("{span}: only hours and smaller units, days and weeks are allowed")]
    CalendarUnits { span: Span },
    #[error("{span}: must be positive")]
    NotPositive { span: Span },
}

/// Converts a written span to a duration. A day is always 24 hours; months and years are
/// rejected because their length depends on the calendar.
pub fn span_to_duration(span: Span) -> Result<SignedDuration, DurationError> {
    let duration = span
        .to_duration(SpanRelativeTo::days_are_24_hours())
        .map_err(|_| DurationError::CalendarUnits { span })?;
    if duration.is_zero() || duration.is_negative() {
        return Err(DurationError::NotPositive { span });
    }
    Ok(duration)
}

/// The written form of a duration, for responses: balanced up to hours, so that an hour is
/// `PT1H` rather than `PT3600S`.
pub fn duration_to_span(duration: SignedDuration) -> Span {
    Span::try_from(duration)
        .and_then(|span| span.round(SpanRound::new().largest(Unit::Hour)))
        .expect("durations from the policy fit in a span")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_and_weeks_are_fixed_length() {
        assert_eq!(
            span_to_duration("7d".parse().unwrap()).unwrap(),
            SignedDuration::from_hours(168)
        );
        assert_eq!(
            span_to_duration("1w 1h".parse().unwrap()).unwrap(),
            SignedDuration::from_hours(169)
        );
    }

    #[test]
    fn calendar_units_and_non_positive_values_are_rejected() {
        assert!(matches!(
            span_to_duration("1mo".parse().unwrap()),
            Err(DurationError::CalendarUnits { .. })
        ));
        assert!(matches!(
            span_to_duration("0s".parse().unwrap()),
            Err(DurationError::NotPositive { .. })
        ));
        assert!(matches!(
            span_to_duration("-1h".parse().unwrap()),
            Err(DurationError::NotPositive { .. })
        ));
    }

    #[test]
    fn written_form_uses_hours_and_minutes() {
        assert_eq!(
            duration_to_span(SignedDuration::from_hours(168)).to_string(),
            "PT168H"
        );
        assert_eq!(
            duration_to_span(SignedDuration::from_mins(90)).to_string(),
            "PT1H30M"
        );
        assert_eq!(
            duration_to_span(SignedDuration::from_secs(45)).to_string(),
            "PT45S"
        );
    }

    #[test]
    fn round_trips_through_the_written_form() {
        let span = duration_to_span(SignedDuration::from_mins(90));
        assert_eq!(
            span_to_duration(span).unwrap(),
            SignedDuration::from_mins(90)
        );
    }
}
