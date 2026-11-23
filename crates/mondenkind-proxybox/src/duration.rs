//! Durations as people write them.

use jiff::{SignedDuration, Span, SpanRelativeTo, SpanRound, Unit};

/// The longest duration taken from whoever writes one: a thousand years, of 8766 hours each.
/// A time is counted from the present with every duration taken, forwards for an expiry and
/// back for a window, and what comes out must be a time that can be written; a duration no
/// longer than this always is one, and can itself be written back as a span. Whoever means
/// longer means no end, which is said by leaving the duration out.
pub const LONGEST: SignedDuration = SignedDuration::from_hours(1000 * 8766);

#[derive(Clone, Debug, thiserror::Error)]
pub enum DurationError {
    #[error("{span}: only hours and smaller units, days and weeks are allowed")]
    CalendarUnits { span: Span },
    #[error("{span}: must be positive")]
    NotPositive { span: Span },
    #[error("{span}: at most 1000 years (8766000h) are allowed")]
    TooLong { span: Span },
}

/// Converts a written span to a duration. A day is always 24 hours; months and years are
/// rejected because their length depends on the calendar, and so is whatever is longer than
/// [`LONGEST`].
pub fn span_to_duration(span: Span) -> Result<SignedDuration, DurationError> {
    let duration = span
        .to_duration(SpanRelativeTo::days_are_24_hours())
        .map_err(|_| DurationError::CalendarUnits { span })?;
    if duration.is_zero() || duration.is_negative() {
        return Err(DurationError::NotPositive { span });
    }
    if duration > LONGEST {
        return Err(DurationError::TooLong { span });
    }
    Ok(duration)
}

/// The most hours a span holds.
const SPAN_HOURS: i64 = 175_307_616;

/// The written form of a duration, for responses: balanced up to hours, so that an hour is
/// `PT1H` rather than `PT3600S`.
///
/// A duration longer than a span holds is written as the longest span. Nothing taken through
/// [`span_to_duration`] is that long, but a store may keep a request from before durations
/// had a limit, and it must still be shown: to whoever lists requests, and to its approvers.
pub fn duration_to_span(duration: SignedDuration) -> Span {
    Span::try_from(duration)
        .and_then(|span| span.round(SpanRound::new().largest(Unit::Hour)))
        .unwrap_or_else(|_| {
            Span::new().hours(if duration.is_negative() {
                -SPAN_HOURS
            } else {
                SPAN_HOURS
            })
        })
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
    fn more_than_a_thousand_years_is_rejected() {
        // The longest is taken, and is written back as it came.
        assert_eq!(
            span_to_duration("8766000h".parse().unwrap()).unwrap(),
            LONGEST
        );
        assert_eq!(
            span_to_duration("365250d".parse().unwrap()).unwrap(),
            LONGEST
        );
        assert_eq!(duration_to_span(LONGEST).to_string(), "PT8766000H");
        // A nanosecond more is not, in whatever units it is written; nor is the longest a
        // span holds, a second more than that, or every unit at its most.
        for written in [
            "8766000h 1ns",
            "365250d 1s",
            "52179w",
            "175307616h",
            "175307616h 1s",
            "1043497w 7304484d 175307616h 10518456960m 631107417600s",
        ] {
            let error = span_to_duration(written.parse().unwrap()).unwrap_err();
            assert!(
                matches!(error, DurationError::TooLong { .. }),
                "{written}: {error}"
            );
            assert!(error.to_string().contains("at most 1000 years"), "{error}");
        }
        // What is taken can be counted from the present, forwards and back.
        let now = jiff::Timestamp::now();
        assert!(now.checked_add(LONGEST).is_ok());
        assert!(now.checked_sub(LONGEST).is_ok());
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
    fn a_duration_no_span_holds_is_written_as_the_longest_span() {
        // The most seconds a span holds, with and without a part of a second, are written
        // as they are.
        let most = SignedDuration::from_hours(SPAN_HOURS);
        assert_eq!(duration_to_span(most).to_string(), "PT175307616H");
        assert_eq!(
            duration_to_span(most + SignedDuration::from_millis(500)).to_string(),
            "PT175307616H0.5S"
        );
        // One second more is not a span, and neither is anything up to the longest duration
        // there is.
        for longer in [
            most + SignedDuration::from_secs(1),
            SignedDuration::from_hours(SPAN_HOURS * 7),
            SignedDuration::MAX,
        ] {
            assert_eq!(duration_to_span(longer).to_string(), "PT175307616H");
            assert_eq!(duration_to_span(-longer).to_string(), "-PT175307616H");
        }
        assert_eq!(
            duration_to_span(SignedDuration::MIN).to_string(),
            "-PT175307616H"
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
