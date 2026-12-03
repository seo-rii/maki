//! `maki check` and `maki-check` print a check report the same way:
//! operators and scripts read its lines (`info:`, `warning:`, `ERROR:`) and
//! its verdict (`check passed`, `check FAILED`), so the text is rendered in
//! one place, here.

use maki_format::checker::CheckReport;

#[test]
fn a_report_renders_its_lines_in_order_and_ends_with_the_verdict() {
    let report = CheckReport {
        errors: vec!["slot 3 does not decode".into()],
        warnings: vec!["journal tail is torn".into(), "second".into()],
        info: vec!["deep check verdict: failed".into()],
    };
    assert_eq!(
        report.render(),
        "info: deep check verdict: failed\n\
         warning: journal tail is torn\n\
         warning: second\n\
         ERROR: slot 3 does not decode\n\
         check FAILED\n"
    );
    assert_eq!(report.verdict(), "FAILED");
}

#[test]
fn a_report_without_errors_passes() {
    let report = CheckReport {
        errors: Vec::new(),
        warnings: vec!["read-only".into()],
        info: Vec::new(),
    };
    assert_eq!(report.render(), "warning: read-only\ncheck passed\n");
    assert_eq!(report.verdict(), "passed");
    assert_eq!(CheckReport::default().render(), "check passed\n");
}
