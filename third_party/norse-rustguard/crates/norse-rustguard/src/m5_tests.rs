//! Tests of M5 part 1: `Matrix`, `Require::known_good`, `GuardBuilder::allow_untested`,
//! `Guard::facts` and `Guard::add_facts`. All run on a fake system.

use crate::matrix::compare_versions;
use crate::testkit::FakeSystem;
use crate::*;
use std::cmp::Ordering;

fn fact(key: &'static str, value: &str, source: Source) -> Fact {
    Fact {
        key,
        value: value.to_string().into(),
        source,
    }
}

/// Hyprland 0.52-0.56 tested, newer Hyprland untested, Sway untested, Weston known bad.
fn matrix() -> Matrix {
    Matrix::builder()
        .row(
            Row::new(Class::Red)
                .when(Pattern::eq("desktop.compositor", "weston"))
                .text("Screenshots do not work on Weston."),
        )
        .row(
            Row::new(Class::Green)
                .when(Pattern::eq("desktop.compositor", "hyprland"))
                .when(Pattern::at_least("desktop.compositor.version", "0.52"))
                .when(Pattern::below("desktop.compositor.version", "0.57"))
                .needs(Pattern::exists("wayland.zwlr_screencopy_manager_v1")),
        )
        .row(
            Row::new(Class::Yellow)
                .when(Pattern::eq("desktop.compositor", "hyprland"))
                .text("This Hyprland version has not been tested."),
        )
        .row(Row::new(Class::Yellow).when(Pattern::eq("desktop.compositor", "sway")))
        .build()
}

fn hyprland(version: &str) -> Vec<Fact> {
    vec![
        fact("desktop.compositor", "hyprland", Source::Socket),
        fact("desktop.compositor.version", version, Source::Socket),
        fact("wayland.zwlr_screencopy_manager_v1", "3", Source::Registry),
    ]
}

// ---- Matrix ----------------------------------------------------------------------------------

#[test]
fn versions_compare_by_their_leading_numbers() {
    let cases = [
        ("0.52.1", "0.52", Some(Ordering::Greater)),
        ("0.52", "0.52.0", Some(Ordering::Equal)),
        ("6.10", "6.9", Some(Ordering::Greater)),
        ("26.04", "26.4", Some(Ordering::Equal)),
        ("v1.2", "1.2", Some(Ordering::Equal)),
        ("1.0.0~beta.8", "1.0.0", Some(Ordering::Equal)),
        ("0.56.0-r2", "0.57", Some(Ordering::Less)),
        ("3.15.14", "3.15.9", Some(Ordering::Greater)),
        ("99999999999999999999999", "1", Some(Ordering::Greater)), // saturates, never panics
        ("git", "1", None),
        ("", "1", None),
        ("1", ".5", None),
    ];
    for (a, b, want) in cases {
        assert_eq!(compare_versions(a, b), want, "{a} vs {b}");
    }
}

#[test]
fn patterns_parse_and_print_back() {
    let ok = [
        ("a.b == x", Pattern::eq("a.b", "x")),
        ("a.b==x y", Pattern::eq("a.b", "x y")),
        (" v >= 0.52 ", Pattern::at_least("v", "0.52")),
        ("v < 1", Pattern::below("v", "1")),
        ("wayland.wl_shm", Pattern::exists("wayland.wl_shm")),
    ];
    for (text, want) in ok {
        let p = Pattern::parse(text).unwrap();
        assert_eq!(p, want, "{text}");
        assert_eq!(Pattern::parse(&p.to_string()).unwrap(), p);
    }
    for bad in [
        "",
        "== x",
        "a b",
        "a ==",
        "v >= soon",
        "v < ",
        "has space >= 1",
    ] {
        assert!(Pattern::parse(bad).is_err(), "{bad:?} should be refused");
    }
}

#[test]
fn classify_gives_each_class_for_the_right_facts() {
    let m = matrix();
    let weston = vec![fact("desktop.compositor", "weston", Source::Socket)];
    let sway = vec![fact("desktop.compositor", "sway", Source::Socket)];
    let unknown = vec![fact("desktop.compositor", "unknown:mycomp", Source::Socket)];
    let mut no_screencopy = hyprland("0.54");
    no_screencopy.retain(|f| f.key != "wayland.zwlr_screencopy_manager_v1");
    let mut screencopy_off = hyprland("0.54");
    screencopy_off.push(fact(
        "wayland.zwlr_screencopy_manager_v1",
        "0",
        Source::Registry,
    ));
    let cases: Vec<(&str, Vec<Fact>, Class, Option<usize>)> = vec![
        ("tested version", hyprland("0.54.1"), Class::Green, Some(2)),
        ("lowest tested", hyprland("0.52"), Class::Green, Some(2)),
        ("newer major", hyprland("0.57"), Class::Yellow, Some(3)),
        ("older", hyprland("0.40"), Class::Yellow, Some(3)),
        ("no version", hyprland("git"), Class::Yellow, Some(3)),
        ("missing global", no_screencopy, Class::Unknown, Some(2)),
        ("global says 0", screencopy_off, Class::Unknown, Some(2)),
        ("untested compositor", sway, Class::Yellow, Some(4)),
        ("known bad", weston, Class::Red, Some(1)),
        ("unknown compositor", unknown, Class::Unknown, None),
        ("no facts", vec![], Class::Unknown, None),
    ];
    for (name, facts, class, row) in cases {
        let c = m.classify(&facts);
        assert_eq!((c.class, c.row), (class, row), "{name}: {c}");
    }
    let c = m.classify(&[fact("desktop.compositor", "hyprland", Source::Socket)]);
    assert_eq!(c.why, "This Hyprland version has not been tested.");
    assert!(c.own_text);
    let mut facts = hyprland("0.54");
    facts.retain(|f| f.key != "wayland.zwlr_screencopy_manager_v1");
    let c = m.classify(&facts);
    assert_eq!(c.why, "wayland.zwlr_screencopy_manager_v1 is not available");
    assert!(!c.own_text);
}

#[test]
fn the_first_matching_row_wins_and_a_later_fact_replaces_an_earlier_one() {
    let m = Matrix::builder()
        .row(Row::new(Class::Red).when(Pattern::eq("gpu", "old")))
        .row(Row::new(Class::Green).when(Pattern::exists("gpu")))
        .row(Row::new(Class::Red))
        .build();
    assert_eq!(
        m.classify(&[fact("gpu", "old", Source::App)]).class,
        Class::Red
    );
    assert_eq!(
        m.classify(&[fact("gpu", "new", Source::App)]).class,
        Class::Green
    );
    assert_eq!(m.classify(&[]).class, Class::Red); // the catch-all row
    let both = [
        fact("gpu", "old", Source::App),
        fact("gpu", "new", Source::App),
    ];
    assert_eq!(m.classify(&both).class, Class::Green); // the newest value counts
}

#[test]
fn json_reads_the_same_matrix_as_the_builder() {
    let json = r#"{"rows": [
        {"class": "red", "when": ["desktop.compositor == weston"], "text": "Screenshots do not work on Weston."},
        {"class": "green", "when": ["desktop.compositor == hyprland", "desktop.compositor.version >= 0.52",
                                    "desktop.compositor.version < 0.57"],
                           "needs": ["wayland.zwlr_screencopy_manager_v1"]},
        {"class": "yellow", "when": ["desktop.compositor == hyprland"], "text": "This Hyprland version has not been tested."},
        {"class": "YELLOW", "when": ["desktop.compositor == sway"]}
    ]}"#;
    assert_eq!(Matrix::from_json(json).unwrap(), matrix());
    assert_eq!(
        Matrix::from_json(r#"{"rows": []}"#).unwrap(),
        Matrix::default()
    );
}

#[test]
fn json_mistakes_are_refused_with_one_sentence() {
    let many = format!(
        r#"{{"rows": [{}]}}"#,
        vec![r#"{"class": "red"}"#; 1025].join(",")
    );
    let cases = [
        ("not json", "the matrix is not valid JSON."),
        (
            "[]",
            "the matrix must be a JSON object with a \"rows\" list.",
        ),
        (
            "{}",
            "the matrix must be a JSON object with a \"rows\" list.",
        ),
        (
            r#"{"rows": [], "row": 1}"#,
            "the matrix has an unknown key \"row\".",
        ),
        (r#"{"rows": [1]}"#, "row 1: a row must be a JSON object."),
        (r#"{"rows": [{}]}"#, "row 1: the class is missing."),
        (
            r#"{"rows": [{"class": "red"}, {"class": "red", "need": []}]}"#,
            "row 2: unknown key \"need\" (a row has class, when, needs and text).",
        ),
        (
            r#"{"rows": [{"class": "red", "when": "a == b"}]}"#,
            "row 1: when must be a list of patterns.",
        ),
        (
            r#"{"rows": [{"class": "red", "needs": [3]}]}"#,
            "row 1: needs must be a list of patterns.",
        ),
        (
            r#"{"rows": [{"class": "red", "when": ["v >= soon"]}]}"#,
            "row 1: \"v >= soon\" does not compare with a version number.",
        ),
        (
            r#"{"rows": [{"class": "red", "text": 1}]}"#,
            "row 1: text must be a sentence.",
        ),
        (&many, "the matrix has 1025 rows; at most 1024 are allowed."),
    ];
    for (json, want) in cases {
        let err = Matrix::from_json(json).unwrap_err();
        assert_eq!(err.to_string(), want, "{json}");
    }
}

// ---- Require::known_good -------------------------------------------------------------------------

fn guard(fake: &FakeSystem) -> Guard {
    GuardBuilder::new("demo").testkit(fake).start_detached()
}

fn direct(g: &Guard, m: &Matrix) -> Feature {
    g.feature(
        "capture.direct",
        "Takes screenshots directly from the compositor",
    )
    .requires(Require::known_good(m))
    .register()
}

fn evs(fake: &FakeSystem) -> Vec<String> {
    fake.records().iter().map(|r| r.ev.clone()).collect()
}

#[test]
fn green_is_on_and_silent() {
    let fake = FakeSystem::new();
    let g = guard(&fake);
    g.add_facts(hyprland("0.54"));
    let f = direct(&g, &matrix());
    assert_eq!(f.state(), State::On);
    assert!(fake.records().is_empty(), "{:?}", evs(&fake));
    // No crash-journal marker around run() for a green combination.
    f.run(|| assert!(fake.crash_markers("demo").is_empty()))
        .unwrap();
    let d = g.describe();
    assert_eq!(
        d.features[0].class.as_deref(),
        Some("green: it has been tested on this system")
    );
    assert!(g.doctor().is_empty());
}

#[test]
fn yellow_is_on_with_one_info_record_and_the_crash_journal() {
    let fake = FakeSystem::new();
    let g = guard(&fake);
    g.add_facts(hyprland("0.60"));
    let f = direct(&g, &matrix());
    assert_eq!(f.state(), State::On);
    let recs = fake.records();
    assert_eq!(evs(&fake), ["feature.untested"]);
    let r = &recs[0];
    assert_eq!(r.lvl, Level::Info);
    assert_eq!(r.feat.as_deref(), Some("capture.direct"));
    assert_eq!(
        r.msg,
        "\"capture.direct\" has not been tested on this system; it runs, and if it crashes, it starts switched off next time."
    );
    let d = r.d.as_ref().unwrap();
    assert_eq!(d.get("class").and_then(json::Value::as_str), Some("yellow"));
    assert_eq!(d.get("row").and_then(json::Value::as_u64), Some(3));
    // While run() is busy the crash journal holds a marker; afterwards it is cleared.
    f.run(|| assert_eq!(fake.crash_markers("demo"), ["capture.direct"]))
        .unwrap();
    assert!(fake.crash_markers("demo").is_empty());
    // The same class again: no second record.
    g.add_facts(hyprland("0.61"));
    g.fact("unrelated", "yes", Source::App);
    assert_eq!(evs(&fake), ["feature.untested"]);
    let text = g.describe().to_string();
    assert!(
        text.contains("[yellow: This Hyprland version has not been tested.]"),
        "{text}"
    );
    let notes: Vec<String> = g.doctor().iter().map(ToString::to_string).collect();
    assert!(
        notes.iter().any(|n| n.starts_with(
            "note: \"capture.direct\" runs on a combination that has not been tested (yellow:"
        )),
        "{notes:?}"
    );
}

#[test]
fn unknown_and_red_are_off_with_one_sentence() {
    let cases: Vec<(&str, Vec<Fact>, &str)> = vec![
        (
            "no row",
            vec![fact("desktop.compositor", "unknown:mycomp", Source::Socket)],
            "\"capture.direct\" is switched off because it has not been tested on this system.",
        ),
        (
            "missing global",
            hyprland("0.54")
                .into_iter()
                .filter(|f| f.key != "wayland.zwlr_screencopy_manager_v1")
                .collect(),
            "\"capture.direct\" is switched off because wayland.zwlr_screencopy_manager_v1 is not available.",
        ),
        (
            "red with its own text",
            vec![fact("desktop.compositor", "weston", Source::Socket)],
            "Screenshots do not work on Weston.",
        ),
    ];
    for (name, facts, sentence) in cases {
        let fake = FakeSystem::new();
        let g = guard(&fake);
        g.add_facts(facts);
        let f = direct(&g, &matrix());
        assert_eq!(f.state(), State::Off, "{name}");
        assert_eq!(f.reason().as_deref(), Some(sentence), "{name}");
        let recs = fake.records();
        assert_eq!(recs.len(), 1, "{name}: {:?}", evs(&fake));
        assert_eq!(
            (recs[0].ev.as_str(), recs[0].lvl),
            ("feature.off", Level::Info)
        );
        assert_eq!(f.run(|| ()).unwrap_err().sentence, sentence);
    }
    // A red row without text, and `because` over everything.
    let m = Matrix::builder()
        .row(Row::new(Class::Red).when(Pattern::exists("x")))
        .build();
    let fake = FakeSystem::new();
    let g = guard(&fake);
    g.fact("x", "yes", Source::App);
    let a = g
        .feature("a", "A")
        .requires(Require::known_good(&m))
        .register();
    let b = g
        .feature("b", "B")
        .requires(Require::known_good(&m).because("B is not made for this computer."))
        .register();
    assert_eq!(
        a.reason().as_deref(),
        Some("\"a\" is switched off because it is known not to work on this system.")
    );
    assert_eq!(
        b.reason().as_deref(),
        Some("B is not made for this computer.")
    );
    let notes: Vec<String> = g.doctor().iter().map(ToString::to_string).collect();
    assert!(
        notes
            .iter()
            .any(|n| n.contains("\"a\" is off because this combination is known not to work")),
        "{notes:?}"
    );
}

#[test]
fn allow_untested_lets_unknown_run_like_yellow_but_never_red() {
    let fake = FakeSystem::new();
    let g = GuardBuilder::new("demo")
        .allow_untested(true)
        .testkit(&fake)
        .start_detached();
    g.fact("desktop.compositor", "unknown:mycomp", Source::Socket);
    let f = direct(&g, &matrix());
    assert_eq!(f.state(), State::On);
    let recs = fake.records();
    assert_eq!(evs(&fake), ["feature.untested"]);
    assert!(recs[0].msg.contains("runs because the program allows it"));
    assert_eq!(
        recs[0].d.as_ref().and_then(|d| d.get("allowed")).cloned(),
        Some(json::Value::Bool(true))
    );
    f.run(|| assert_eq!(fake.crash_markers("demo"), ["capture.direct"]))
        .unwrap();
    assert!(g.describe().to_string().contains(
        "[unknown: it has not been tested on this system; tried because the program allows untested combinations]"
    ));
    // Red stays off.
    g.fact("desktop.compositor", "weston", Source::Socket);
    assert_eq!(f.state(), State::Off);
    assert_eq!(
        f.reason().as_deref(),
        Some("Screenshots do not work on Weston.")
    );
}

#[test]
fn the_rustguard_variable_cannot_allow_untested_combinations() {
    for value in [
        "allow_untested",
        "allow_untested=on",
        "capture.direct=on",
        "*=on",
    ] {
        let fake = FakeSystem::new().env("RUSTGUARD", value);
        let g = guard(&fake);
        g.fact("desktop.compositor", "unknown:mycomp", Source::Socket);
        let f = direct(&g, &matrix());
        assert_eq!(f.state(), State::Off, "RUSTGUARD={value}");
    }
    // It can still switch a green feature off.
    let fake = FakeSystem::new().env("RUSTGUARD", "capture.direct=off");
    let g = guard(&fake);
    g.add_facts(hyprland("0.54"));
    assert_eq!(direct(&g, &matrix()).state(), State::Off);
}

#[test]
fn a_crash_in_the_journal_demotes_green_to_yellow() {
    let fake = FakeSystem::new();
    fake.crash_marker("demo", "capture.direct");
    let g = guard(&fake);
    g.add_facts(hyprland("0.54"));
    let f = direct(&g, &matrix());
    // Off for this run (the crash journal), and the class says why.
    assert_eq!(f.state(), State::Off);
    assert_eq!(
        g.describe().features[0].class.as_deref(),
        Some("yellow: it stopped the program last time")
    );
    let evs = evs(&fake);
    assert!(evs.contains(&"feature.off".to_string()), "{evs:?}");
    assert!(!evs.contains(&"feature.untested".to_string()), "{evs:?}");
    // The next start (no marker any more) is green again.
    let fake2 = FakeSystem::new();
    let g2 = guard(&fake2);
    g2.add_facts(hyprland("0.54"));
    assert_eq!(direct(&g2, &matrix()).state(), State::On);
}

#[test]
fn the_class_follows_the_facts() {
    let fake = FakeSystem::new();
    let g = guard(&fake);
    let f = direct(&g, &matrix());
    assert_eq!(f.state(), State::Off); // nothing known yet: unknown
    g.add_facts(hyprland("0.54"));
    assert_eq!(f.state(), State::On); // green
    g.fact("desktop.compositor.version", "0.60", Source::Socket);
    assert_eq!(f.state(), State::On); // yellow
    g.fact("desktop.compositor", "weston", Source::Socket);
    assert_eq!(f.state(), State::Off); // red
    g.add_facts(hyprland("0.60"));
    assert_eq!(f.state(), State::On); // yellow again: announced again
    assert_eq!(
        evs(&fake),
        [
            "feature.off",
            "feature.on",
            "feature.untested",
            "feature.off",
            "feature.on",
            "feature.untested"
        ]
    );
}

#[test]
fn known_good_combines_with_other_requirements() {
    let fake = FakeSystem::new();
    let g = guard(&fake);
    g.add_facts(hyprland("0.60")); // yellow
    let f = g
        .feature("overlay", "Draws the selection")
        .requires(Require::known_good(&matrix()).and(Require::fact("wayland.zwlr_layer_shell_v1")))
        .register();
    assert_eq!(f.state(), State::Off);
    assert_eq!(
        f.reason().as_deref(),
        Some("\"overlay\" is switched off because wayland.zwlr_layer_shell_v1 is not available.")
    );
    // The class is known even while another part is not met, and no untested record is written
    // while the feature is off.
    assert!(
        g.describe().features[0]
            .class
            .as_deref()
            .unwrap()
            .starts_with("yellow:")
    );
    assert!(!evs(&fake).contains(&"feature.untested".to_string()));
    g.fact("wayland.zwlr_layer_shell_v1", "5", Source::Registry);
    assert_eq!(f.state(), State::On);
    assert_eq!(
        evs(&fake),
        ["feature.off", "feature.on", "feature.untested"]
    );
}

#[test]
fn the_report_shows_the_class_and_the_facts() {
    let fake = FakeSystem::new();
    let g = guard(&fake);
    g.add_facts(vec![fact("desktop.compositor", "weston", Source::Socket)]);
    let _f = direct(&g, &matrix());
    let report = g.report().render();
    assert!(
        report.contains("desktop.compositor = weston (socket)"),
        "{report}"
    );
    assert!(
        report.contains("[red: Screenshots do not work on Weston.]"),
        "{report}"
    );
    assert!(report.contains("is known not to work"), "{report}");
}

#[test]
fn facts_reads_back_every_fact_and_add_facts_checks_once() {
    let fake = FakeSystem::new();
    let g = guard(&fake);
    let f = direct(&g, &matrix());
    g.add_facts(hyprland("0.54"));
    assert_eq!(f.state(), State::On);
    // One off (at registration) and one on: no flapping while the three facts arrived.
    assert_eq!(evs(&fake), ["feature.off", "feature.on"]);
    let facts = g.facts();
    let keys: Vec<&str> = facts.iter().map(|f| f.key).collect();
    assert_eq!(
        keys,
        [
            "desktop.compositor",
            "desktop.compositor.version",
            "wayland.zwlr_screencopy_manager_v1"
        ]
    );
    g.add_facts([fact("desktop.compositor.version", "0.55", Source::Socket)]);
    assert_eq!(g.facts().len(), 3);
    assert_eq!(
        g.get_fact("desktop.compositor.version").unwrap().value,
        "0.55"
    );
}

#[test]
fn a_guard_that_does_nothing_keeps_every_feature_on() {
    let g = GuardBuilder::new("demo")
        .testkit(&FakeSystem::new().env("RUSTGUARD", "off"))
        .start_detached();
    g.add_facts([fact("desktop.compositor", "weston", Source::Socket)]);
    assert!(direct(&g, &matrix()).is_enabled());
    assert!(g.facts().is_empty());
}
