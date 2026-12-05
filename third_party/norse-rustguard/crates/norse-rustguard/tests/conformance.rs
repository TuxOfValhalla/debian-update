//! Conformance: the fixture files are well formed and consistent with each other, and the RustGuard
//! reader, redactor and verdict logic read them the way `expected.json` and `verdicts.json` say.
//! `serde_json` (a dev-dependency) is the independent reference; the code under test has its own JSON.

use norse_rustguard::recorder::{self, Redactor};
use norse_rustguard::{Category, EventReport, Hold, Instance, Level, Scope, Verdict, held_scopes};
use serde_json::Value;
use std::path::PathBuf;

fn fixture(name: &str) -> String {
    let path: PathBuf = [env!("CARGO_MANIFEST_DIR"), "..", "..", "conformance", name]
        .iter()
        .collect();
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()))
}

fn json(name: &str) -> Value {
    serde_json::from_str(&fixture(name)).unwrap_or_else(|e| panic!("{name} is not valid JSON: {e}"))
}

#[test]
fn records_are_valid_jsonl_under_the_size_limit() {
    let text = fixture("records.jsonl");
    let mut n = 0;
    for (i, line) in text.lines().enumerate() {
        let v: Value = serde_json::from_str(line).unwrap_or_else(|e| panic!("line {}: {e}", i + 1));
        assert!(v.is_object(), "line {} is not an object", i + 1);
        assert!(line.len() <= 4000, "line {} is over 4000 bytes", i + 1);
        n += 1;
    }
    assert!((15..=25).contains(&n), "expected 15-25 lines, got {n}");
}

#[test]
fn expected_matches_records_one_to_one() {
    let lines = fixture("records.jsonl").lines().count();
    let expected = json("expected.json");
    let recs = expected["records"].as_object().expect("records object");
    assert_eq!(recs.len(), lines);
    for i in 1..=lines {
        let e = recs
            .get(&i.to_string())
            .unwrap_or_else(|| panic!("no entry for line {i}"));
        assert!(e["valid"].is_boolean());
        for k in ["has_feat", "has_v", "has_app", "has_pid", "redact_required"] {
            assert!(e[k].is_boolean(), "line {i}: {k}");
        }
        if e["valid"] == true {
            let levels = ["INFO", "WARN", "HOLD", "RESCUE", "VETO", "ERROR"];
            assert!(
                levels.contains(&e["lvl"].as_str().unwrap_or("")),
                "line {i}: lvl"
            );
            assert!(e["cat"].is_string(), "line {i}: cat");
        }
        assert_eq!(
            e["redact_required"] == true,
            e["redact"].is_object(),
            "line {i}: redact"
        );
    }
    assert!(expected["redaction_context"]["home"].is_string());
    assert!(expected["redaction_context"]["word_rule"].is_string());
}

#[test]
fn fixture_uses_only_synthetic_names() {
    let text = fixture("records.jsonl");
    for part in text.split("/home/").skip(1) {
        assert!(
            part.starts_with("exampleuser") || part.starts_with("otheruser"),
            "real-looking home path"
        );
    }
}

#[test]
fn verdicts_have_the_expected_structure() {
    let v = json("verdicts.json");
    let names: Vec<&str> = v["verdicts"]
        .as_array()
        .expect("verdicts")
        .iter()
        .filter_map(|x| x["name"].as_str())
        .collect();
    assert_eq!(names, ["Pass", "Note", "Hold", "Veto"]);
    for item in v["verdicts"].as_array().unwrap() {
        assert!(item["description"].is_string());
    }
    for key in ["rules", "cases", "scope_cases"] {
        let arr = v[key].as_array().unwrap_or_else(|| panic!("{key} array"));
        assert!(!arr.is_empty());
        for item in arr {
            assert!(
                item["id"].is_string() && item["description"].is_string(),
                "{key}: id and description"
            );
        }
    }
    for c in v["cases"].as_array().unwrap() {
        assert!(c["verdict"]["kind"].is_string() && c["expect"]["kind"].is_string());
    }
    // A hold is written as HOLD; readers also accept WARN.
    let hold = &v["verdicts"][2];
    let accepted: Vec<&str> = hold["accepted_logged_levels"]
        .as_array()
        .expect("accepted_logged_levels")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(accepted, ["HOLD", "WARN"]);
    assert_eq!(hold["logged_level"], "HOLD");
    // A held record logged as WARN is read as WARN, and the reader does not fail on it.
    let line =
        r#"{"ts":"2026-11-01T12:00:00Z","cat":"ENV","lvl":"WARN","ev":"check.hold","msg":"Held."}"#;
    assert_eq!(recorder::parse_line(line).map(|r| r.lvl), Some(Level::Warn));
}

/// The contract categories of `expected.json`'s reader rules, in order.
const CONTRACT: [&str; 10] = [
    "SYSTEM", "APP", "FEATURE", "PANIC", "MEMORY", "CPU", "THREAD", "ENV", "LIB", "CONFIG",
];

#[test]
fn the_contract_categories_are_the_documented_ones_and_all_are_covered() {
    let expected = json("expected.json");
    let rules: String = expected["reader_rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        rules.contains(&format!("Contract categories: {}.", CONTRACT.join(", "))),
        "{rules}"
    );
    // The constants of the crate are exactly the contract categories.
    let constants = [
        Category::SYSTEM,
        Category::APP,
        Category::FEATURE,
        Category::PANIC,
        Category::MEMORY,
        Category::CPU,
        Category::THREAD,
        Category::ENV,
        Category::LIB,
        Category::CONFIG,
    ];
    let names: Vec<&str> = constants.iter().map(Category::as_str).collect();
    assert_eq!(names, CONTRACT);
    for c in &constants {
        assert_eq!(c.contract(), c.as_str());
    }
    // Every contract category occurs in the fixture, and so does a category outside the list.
    let text = fixture("records.jsonl");
    let recs: Vec<recorder::Record> = text.lines().filter_map(recorder::parse_line).collect();
    for c in CONTRACT {
        assert!(
            recs.iter().any(|r| r.contract_category() == c),
            "{c} is not covered"
        );
    }
    assert!(
        recs.iter()
            .any(|r| r.cat.as_str() == "CAPTURE" && r.contract_category() == "SYSTEM"),
        "an open category is kept as written and read as SYSTEM"
    );
    // No aliases: a name that is not in the list is SYSTEM, whatever it looks like.
    for name in ["BOOT", "WARNING", "SYSTEMS", "CONFIGURATION"] {
        assert_eq!(Category::new(leak(name)).contract(), "SYSTEM", "{name}");
    }
}

#[test]
fn the_reader_reads_every_line_as_expected() {
    let expected = json("expected.json");
    for (i, line) in fixture("records.jsonl").lines().enumerate() {
        let n = i + 1;
        let e = &expected["records"][n.to_string()];
        let r = recorder::parse_line(line);
        assert_eq!(r.is_some(), e["valid"] == true, "line {n}: valid");
        let Some(r) = r else { continue };
        assert_eq!(
            r.contract_category(),
            e["cat"].as_str().unwrap(),
            "line {n}: cat"
        );
        assert_eq!(r.lvl.as_str(), e["lvl"].as_str().unwrap(), "line {n}: lvl");
        assert_eq!(r.feat.is_some(), e["has_feat"] == true, "line {n}: feat");
        assert_eq!(r.v.is_some(), e["has_v"] == true, "line {n}: v");
        assert_eq!(r.app.is_some(), e["has_app"] == true, "line {n}: app");
        assert_eq!(r.pid.is_some(), e["has_pid"] == true, "line {n}: pid");
        // The message is never shortened or altered by the reader.
        let raw: Value = serde_json::from_str(line).unwrap();
        let msg = raw
            .get("msg")
            .or_else(|| raw.get("message"))
            .and_then(Value::as_str)
            .unwrap();
        assert_eq!(r.msg, msg, "line {n}: msg");
        // Writing the record again gives a line the reader reads the same way.
        let again =
            recorder::parse_line(&r.to_line()).unwrap_or_else(|| panic!("line {n}: re-read"));
        assert_eq!(again.contract_category(), r.contract_category());
        assert_eq!(
            (again.lvl, &again.msg, &again.d),
            (r.lvl, &r.msg, &r.d),
            "line {n}: round trip"
        );
    }
}

#[test]
fn reading_a_file_skips_invalid_lines() {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "..",
        "..",
        "conformance",
        "records.jsonl",
    ]
    .iter()
    .collect();
    let all = recorder::read_records(&path).unwrap();
    let expected = json("expected.json");
    let valid = expected["records"]
        .as_object()
        .unwrap()
        .values()
        .filter(|e| e["valid"] == true)
        .count();
    assert_eq!(all.len(), valid);
}

#[test]
fn redaction_matches_the_contract() {
    let expected = json("expected.json");
    let ctx = &expected["redaction_context"];
    let s = |k: &str| ctx[k].as_str().map(str::to_string);
    let r = Redactor::new(s("home"), s("user"), s("host"));
    let lines: Vec<String> = fixture("records.jsonl")
        .lines()
        .map(str::to_string)
        .collect();
    for (key, e) in expected["records"].as_object().unwrap() {
        let raw: Value = serde_json::from_str(&lines[key.parse::<usize>().unwrap() - 1]).unwrap();
        let Some(fields) = e["redact"].as_object() else {
            // Lines without personal data must come out unchanged.
            if let Some(m) = raw["msg"].as_str() {
                assert_eq!(r.redact(m), m, "line {key}: unchanged");
            }
            continue;
        };
        for (field, want) in fields {
            let got = match field.strip_prefix("d.") {
                Some(k) => raw["d"][k].as_str(),
                None => raw[field.as_str()].as_str(),
            }
            .unwrap_or_else(|| panic!("line {key}: {field} missing"));
            assert_eq!(r.redact(got), want.as_str().unwrap(), "line {key}: {field}");
        }
    }
}

fn leak(s: &str) -> &'static str {
    Box::leak(s.to_string().into_boxed_str())
}

/// A scope as a writer makes it: `group:id` is an instance scope (G2), anything else a feature.
fn scope(s: &str) -> Scope {
    match Instance::parse(s) {
        Some(i) => Scope::Instance(i),
        None => Scope::feature(leak(s)),
    }
}

fn verdict(v: &Value) -> Verdict {
    let text = |k: &str| v[k].as_str().unwrap_or_default().to_string();
    match v["kind"].as_str().unwrap() {
        "Pass" => Verdict::Pass,
        "Note" => Verdict::note(text("msg")),
        "Hold" => {
            let scopes = v["scope"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| scope(s.as_str().unwrap()));
            let mut h = Hold::new(scopes, text("reason"));
            if let Some(f) = v["fix"].as_str() {
                h = h.fix(f.to_string());
            }
            Verdict::Hold(h)
        }
        "Veto" => Verdict::veto(scope(v["scope"].as_str().unwrap()), text("msg")),
        k => panic!("unknown kind {k}"),
    }
}

fn kind(v: &Verdict) -> &'static str {
    match v {
        Verdict::Pass => "Pass",
        Verdict::Note(_) => "Note",
        Verdict::Hold(_) => "Hold",
        Verdict::Veto(_) => "Veto",
        _ => "other",
    }
}

#[test]
fn verdict_cases_follow_the_rules() {
    let v = json("verdicts.json");
    for c in v["cases"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        let is_guard = c["hook"].as_str().unwrap().starts_with("Guard");
        let out = verdict(&c["verdict"]).from_source(is_guard);
        let want = &c["expect"];
        assert_eq!(kind(&out), want["kind"].as_str().unwrap(), "{id}: kind");
        assert_eq!(
            out.logged_level().map(|l| l.as_str()),
            want["logged_level"].as_str(),
            "{id}: level"
        );
        if let Some(t) = want["text"].as_str() {
            assert_eq!(out.text().as_deref(), Some(t), "{id}: text");
        }
        if let (Some(scopes), Verdict::Hold(h)) = (want["scope"].as_array(), &out) {
            let got: Vec<&str> = h.scope.iter().map(Scope::as_str).collect();
            let want: Vec<&str> = scopes.iter().map(|s| s.as_str().unwrap()).collect();
            assert_eq!(got, want, "{id}: scope");
        }
        // A downgraded hold or veto keeps its text (R3, R4).
        if !is_guard && matches!(c["verdict"]["kind"].as_str(), Some("Hold" | "Veto")) {
            assert_eq!(out.text(), verdict(&c["verdict"]).text(), "{id}: note text");
        }
    }
}

#[test]
fn scope_cases_follow_the_rules() {
    let v = json("verdicts.json");
    let strings = |x: &Value| -> Vec<String> {
        x.as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap().to_string())
            .collect()
    };
    for c in v["scope_cases"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        if let Some(held) = c.get("held") {
            let h = Hold::new(strings(held).iter().map(|s| scope(s)), "held");
            let report = EventReport {
                verdicts: vec![("GuardA", Verdict::Hold(h))],
            };
            let q = c["query"].as_str().unwrap();
            assert_eq!(report.is_held(q), c["is_held"] == true, "{id}");
        } else if let Some(holds) = c.get("holds") {
            let holds: Vec<Hold> = holds
                .as_array()
                .unwrap()
                .iter()
                .map(|h| Hold::new(strings(h).iter().map(|s| scope(s)), "held"))
                .collect();
            assert_eq!(held_scopes(&holds), strings(&c["held_scopes"]), "{id}");
        } else if let Some(vetoed) = c.get("vetoed") {
            let verdicts = strings(vetoed)
                .iter()
                .map(|s| ("GuardB", Verdict::veto(scope(s), "Stop.")))
                .collect();
            let report = EventReport { verdicts };
            assert_eq!(
                report.is_stopped(c["query"].as_str().unwrap()),
                c["is_stopped"] == true,
                "{id}"
            );
        } else if let Some(s) = c.get("scope") {
            let sc = if let Some(g) = s["group"].as_str() {
                Scope::group(leak(g))
            } else {
                let p = strings(&s["instance"]);
                Scope::instance(&p[0], &p[1])
            };
            for q in strings(&c["matches"]) {
                assert!(sc.matches(&q), "{id}: {sc} must match {q}");
            }
            for q in strings(&c["does_not_match"]) {
                assert!(!sc.matches(&q), "{id}: {sc} must not match {q}");
            }
        } else if let Some(valid) = c.get("parse_valid") {
            for n in strings(valid) {
                let i = Instance::parse(&n).unwrap_or_else(|| panic!("{id}: {n} is valid"));
                assert_eq!(i.as_str(), n, "{id}: nothing is replaced");
            }
            for n in strings(&c["parse_invalid"]) {
                assert!(Instance::parse(&n).is_none(), "{id}: {n} is refused");
            }
        } else if let Some(parts) = c.get("instance") {
            let p = strings(parts);
            let made = Scope::instance(&p[0], &p[1]);
            assert_eq!(made.as_str(), c["as_str"].as_str().unwrap(), "{id}");
            assert!(
                Instance::parse(made.as_str()).is_some(),
                "{id}: readable again"
            );
        } else {
            panic!("{id}: unknown scope case");
        }
    }
}
