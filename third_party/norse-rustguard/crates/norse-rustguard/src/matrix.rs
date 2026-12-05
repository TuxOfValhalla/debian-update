//! Known-good combinations: a small allowlist that sorts the facts of this environment into
//! [`Class::Green`], [`Class::Yellow`], [`Class::Unknown`] or [`Class::Red`].
//!
//! The program owns the content (which desktops, versions or drivers it has tested); RustGuard only
//! applies it, through [`Require::known_good`](crate::Require::known_good). A matrix is a list of
//! rows, read from the top: the first row whose `when` patterns all match decides the class. A row
//! can also name facts it `needs` (for example a protocol the feature uses); when one is missing, the
//! class is `Unknown` instead. When no row matches, the class is `Unknown`.

use crate::Text;
use crate::facts::Fact;
use crate::json::Value;
use std::cmp::Ordering;
use std::fmt;

/// At most this many rows are read from JSON.
const MAX_ROWS: usize = 1024;
/// At most this many patterns per list (`when`, `needs`) are read from JSON.
const MAX_PATTERNS: usize = 64;

/// How well a combination of facts is known to work.
///
/// | Class | Means | A feature that requires it |
/// |---|---|---|
/// | `Green` | tested and known to work | is on, silently |
/// | `Yellow` | identified, but not tested (or a newer version than tested) | is on, with one INFO record; a crash in it is remembered |
/// | `Unknown` | not identified, or something it needs is missing | is off with one sentence (unless the program allows untested combinations) |
/// | `Red` | known not to work | is off with one sentence, always |
///
/// ```
/// use norse_rustguard::Class;
///
/// assert_eq!(Class::Yellow.to_string(), "yellow");
/// assert!(Class::Red > Class::Unknown && Class::Unknown > Class::Green); // ordered from good to bad
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Class {
    /// Tested and known to work.
    Green,
    /// Identified but not tested, or newer than what was tested.
    Yellow,
    /// Not identified, or something needed is missing.
    Unknown,
    /// Known not to work.
    Red,
}

impl Class {
    /// Lower-case name: `green`, `yellow`, `unknown`, `red`.
    pub fn as_str(self) -> &'static str {
        match self {
            Class::Green => "green",
            Class::Yellow => "yellow",
            Class::Unknown => "unknown",
            Class::Red => "red",
        }
    }

    fn parse(s: &str) -> Option<Class> {
        match s.trim().to_ascii_lowercase().as_str() {
            "green" => Some(Class::Green),
            "yellow" => Some(Class::Yellow),
            "unknown" => Some(Class::Unknown),
            "red" => Some(Class::Red),
            _ => None,
        }
    }
}

impl fmt::Display for Class {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Op {
    Exists,
    Eq(Text),
    AtLeast(Text),
    Below(Text),
}

/// A test on one fact: it exists (and is true), it equals a value, or its version is at least / below
/// a version. Versions compare by their leading numbers: `0.52.1 >= 0.52`, `6.10 > 6.9`, `1.0.0~beta`
/// counts as `1.0.0`. A fact that is missing, or has no number where a version is expected, never
/// matches.
///
/// ```
/// use norse_rustguard::Pattern;
///
/// let p = Pattern::parse("desktop.compositor.version >= 0.52")?;
/// assert_eq!(p, Pattern::at_least("desktop.compositor.version", "0.52"));
/// assert_eq!(Pattern::eq("desktop.compositor", "sway").to_string(), "desktop.compositor == sway");
/// assert_eq!(Pattern::parse("wayland.zwlr_layer_shell_v1")?, Pattern::exists("wayland.zwlr_layer_shell_v1"));
/// # Ok::<(), norse_rustguard::MatrixError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pattern {
    key: Text,
    op: Op,
}

impl Pattern {
    /// The fact `key` exists and is true (not empty, `0`, `false`, `no` or `off`).
    pub fn exists(key: impl Into<Text>) -> Self {
        Pattern {
            key: key.into(),
            op: Op::Exists,
        }
    }

    /// The fact `key` has exactly this value (case matters).
    pub fn eq(key: impl Into<Text>, value: impl Into<Text>) -> Self {
        Pattern {
            key: key.into(),
            op: Op::Eq(value.into()),
        }
    }

    /// The fact `key` is a version at least `version`.
    pub fn at_least(key: impl Into<Text>, version: impl Into<Text>) -> Self {
        Pattern {
            key: key.into(),
            op: Op::AtLeast(version.into()),
        }
    }

    /// The fact `key` is a version below `version`.
    pub fn below(key: impl Into<Text>, version: impl Into<Text>) -> Self {
        Pattern {
            key: key.into(),
            op: Op::Below(version.into()),
        }
    }

    /// Reads `key == value`, `key >= version`, `key < version` or a bare `key` (exists).
    pub fn parse(text: &str) -> Result<Self, MatrixError> {
        let text = text.trim();
        let split = |op: &str| {
            text.split_once(op)
                .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        };
        let (key, op) = if let Some((k, v)) = split("==") {
            (k, Op::Eq(v.into()))
        } else if let Some((k, v)) = split(">=") {
            (k, Op::AtLeast(v.into()))
        } else if let Some((k, v)) = split("<") {
            (k, Op::Below(v.into()))
        } else {
            (text.to_string(), Op::Exists)
        };
        if key.is_empty() || key.chars().any(char::is_whitespace) {
            return Err(MatrixError::new(format!(
                "\"{text}\" does not start with a fact name"
            )));
        }
        match &op {
            Op::Eq(v) if v.is_empty() => {
                return Err(MatrixError::new(format!("\"{text}\" has no value")));
            }
            Op::AtLeast(v) | Op::Below(v) if version_parts(v).is_none() => {
                return Err(MatrixError::new(format!(
                    "\"{text}\" does not compare with a version number"
                )));
            }
            _ => {}
        }
        Ok(Pattern {
            key: key.into(),
            op,
        })
    }

    /// The fact name.
    pub fn key(&self) -> &str {
        &self.key
    }

    pub(crate) fn matches(&self, facts: &[Fact]) -> bool {
        let Some(f) = facts.iter().rev().find(|f| f.key == self.key) else {
            return false;
        };
        match &self.op {
            Op::Exists => f.is_true(),
            Op::Eq(v) => f.value == *v,
            Op::AtLeast(v) => compare_versions(&f.value, v).is_some_and(Ordering::is_ge),
            Op::Below(v) => compare_versions(&f.value, v).is_some_and(Ordering::is_lt),
        }
    }
}

impl fmt::Display for Pattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.op {
            Op::Exists => write!(f, "{}", self.key),
            Op::Eq(v) => write!(f, "{} == {v}", self.key),
            Op::AtLeast(v) => write!(f, "{} >= {v}", self.key),
            Op::Below(v) => write!(f, "{} < {v}", self.key),
        }
    }
}

/// The leading numbers of a version (`v0.52.1-r2` gives `[0, 52, 1]`); `None` without a number.
fn version_parts(s: &str) -> Option<Vec<u64>> {
    let s = s.trim();
    let s = s.strip_prefix(['v', 'V']).unwrap_or(s);
    let mut out = Vec::new();
    for part in s.split('.').take(8) {
        let digits: &str = &part[..part.bytes().take_while(u8::is_ascii_digit).count()];
        if digits.is_empty() {
            break;
        }
        out.push(digits.parse::<u64>().unwrap_or(u64::MAX));
        if digits.len() < part.len() {
            break; // `0~beta`, `1-r2`: the rest is not a number
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Compares two versions by their leading numbers (missing parts count as 0).
pub(crate) fn compare_versions(a: &str, b: &str) -> Option<Ordering> {
    let (a, b) = (version_parts(a)?, version_parts(b)?);
    let n = a.len().max(b.len());
    let at = |v: &[u64], i: usize| v.get(i).copied().unwrap_or(0);
    Some(
        (0..n)
            .map(|i| at(&a, i).cmp(&at(&b, i)))
            .find(|o| o.is_ne())
            .unwrap_or(Ordering::Equal),
    )
}

/// One row of a [`Matrix`]: when these facts match, the combination has this class.
///
/// ```
/// use norse_rustguard::{Class, Pattern, Row};
///
/// let row = Row::new(Class::Green)
///     .when(Pattern::eq("desktop.compositor", "hyprland"))
///     .when(Pattern::at_least("desktop.compositor.version", "0.52"))
///     .needs(Pattern::exists("wayland.zwlr_layer_shell_v1"))
///     .text("Tested on Hyprland 0.52 and newer.");
/// assert_eq!(row.class(), Class::Green);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    class: Class,
    when: Vec<Pattern>,
    needs: Vec<Pattern>,
    text: Option<Text>,
}

impl Row {
    /// A row of this class that matches everything until [`when`](Self::when) narrows it.
    pub fn new(class: Class) -> Self {
        Row {
            class,
            when: Vec::new(),
            needs: Vec::new(),
            text: None,
        }
    }

    /// The row applies only when this pattern matches too.
    #[must_use]
    pub fn when(mut self, p: Pattern) -> Self {
        self.when.push(p);
        self
    }

    /// When the row applies but this pattern does not match, the class is `Unknown` (something the
    /// feature needs is missing).
    #[must_use]
    pub fn needs(mut self, p: Pattern) -> Self {
        self.needs.push(p);
        self
    }

    /// Your own sentence for this row. For a `Red` or `Unknown` row it is the sentence users see
    /// when the feature is switched off; for the others it is shown in `describe()` and the report.
    #[must_use]
    pub fn text(mut self, sentence: impl Into<Text>) -> Self {
        self.text = Some(sentence.into());
        self
    }

    /// The class of the row.
    pub fn class(&self) -> Class {
        self.class
    }
}

/// The result of [`Matrix::classify`]: the class, the row that decided it and why.
///
/// ```
/// use norse_rustguard::{Class, Matrix};
///
/// let matrix = Matrix::builder().build(); // no rows: everything is unknown
/// let c = matrix.classify(&[]);
/// assert_eq!((c.class, c.row), (Class::Unknown, None));
/// assert_eq!(c.why, "it has not been tested on this system");
/// ```
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Classification {
    /// The class.
    pub class: Class,
    /// The row that decided it (counted from 1), or `None` when no row matched.
    pub row: Option<usize>,
    /// Why, in a few words, or the row's own sentence.
    pub why: String,
    /// The row's own sentence was used for `why` (it is a full sentence, not a few words).
    pub own_text: bool,
}

impl fmt::Display for Classification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.class, self.why)?;
        if let Some(r) = self.row {
            write!(f, " (row {r})")?;
        }
        Ok(())
    }
}

/// An error in a matrix written as JSON, in one sentence.
///
/// ```
/// use norse_rustguard::Matrix;
///
/// let err = Matrix::from_json(r#"{"rows": [{"class": "blue"}]}"#).unwrap_err();
/// assert_eq!(err.to_string(), "row 1: the class must be green, yellow, unknown or red, not \"blue\".");
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatrixError {
    message: String,
}

impl MatrixError {
    fn new(message: String) -> Self {
        MatrixError { message }
    }
}

impl fmt::Display for MatrixError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)?;
        if !self.message.ends_with('.') {
            f.write_str(".")?;
        }
        Ok(())
    }
}

impl std::error::Error for MatrixError {}

/// A list of known-good (and known-bad) combinations of facts. Build it in code with
/// [`Matrix::builder`] or read it from JSON with [`Matrix::from_json`]; use it with
/// [`Require::known_good`](crate::Require::known_good).
///
/// The JSON form is an object with a list of rows; each row has a `class`, and optionally `when`
/// and `needs` (lists of patterns, see [`Pattern::parse`]) and `text`:
///
/// ```
/// use norse_rustguard::{Class, Fact, Matrix, Source};
///
/// let matrix = Matrix::from_json(r#"{"rows": [
///     {"class": "red",    "when": ["desktop.compositor == weston"], "text": "Weston cannot share the screen with programs."},
///     {"class": "green",  "when": ["desktop.compositor == hyprland", "desktop.compositor.version >= 0.52"],
///                         "needs": ["wayland.zwlr_screencopy_manager_v1"]},
///     {"class": "yellow", "when": ["desktop.compositor == hyprland"]}
/// ]}"#)?;
/// let facts = [
///     Fact { key: "desktop.compositor", value: "hyprland".into(), source: Source::Socket },
///     Fact { key: "wayland.zwlr_screencopy_manager_v1", value: "3".into(), source: Source::Registry },
/// ];
/// // No version known: the green row does not match, the yellow one does.
/// assert_eq!(matrix.classify(&facts).class, Class::Yellow);
/// # Ok::<(), norse_rustguard::MatrixError>(())
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Matrix {
    rows: Vec<Row>,
}

/// Builds a [`Matrix`] row by row.
///
/// ```
/// use norse_rustguard::{Class, Matrix, Pattern, Row};
///
/// let matrix = Matrix::builder()
///     .row(Row::new(Class::Red).when(Pattern::eq("desktop.compositor", "weston")))
///     .row(Row::new(Class::Green).when(Pattern::eq("desktop.compositor", "hyprland")))
///     .build();
/// assert_eq!(matrix.rows().len(), 2);
/// ```
#[derive(Clone, Debug, Default)]
#[must_use = "a matrix exists only after build()"]
pub struct MatrixBuilder {
    rows: Vec<Row>,
}

impl MatrixBuilder {
    /// Adds a row below the ones added before (the first matching row wins).
    pub fn row(mut self, row: Row) -> Self {
        self.rows.push(row);
        self
    }

    /// The matrix.
    pub fn build(self) -> Matrix {
        Matrix { rows: self.rows }
    }
}

impl Matrix {
    /// An empty builder.
    pub fn builder() -> MatrixBuilder {
        MatrixBuilder::default()
    }

    /// Reads a matrix from JSON (see [`Matrix`] for the format). Unknown keys are refused, so a typing
    /// mistake in the program's own file is found at once.
    pub fn from_json(text: &str) -> Result<Matrix, MatrixError> {
        let v = Value::parse(text)
            .ok_or_else(|| MatrixError::new("the matrix is not valid JSON".into()))?;
        let Value::Object(top) = &v else {
            return Err(MatrixError::new(
                "the matrix must be a JSON object with a \"rows\" list".into(),
            ));
        };
        if let Some((k, _)) = top.iter().find(|(k, _)| k != "rows") {
            return Err(MatrixError::new(format!(
                "the matrix has an unknown key \"{k}\""
            )));
        }
        let Some(Value::Array(rows)) = v.get("rows") else {
            return Err(MatrixError::new(
                "the matrix must be a JSON object with a \"rows\" list".into(),
            ));
        };
        if rows.len() > MAX_ROWS {
            return Err(MatrixError::new(format!(
                "the matrix has {} rows; at most {MAX_ROWS} are allowed",
                rows.len()
            )));
        }
        let mut out = Vec::with_capacity(rows.len());
        for (i, r) in rows.iter().enumerate() {
            out.push(
                row_from_json(r).map_err(|e| MatrixError::new(format!("row {}: {e}", i + 1)))?,
            );
        }
        Ok(Matrix { rows: out })
    }

    /// The rows, in order.
    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    /// The class of these facts: the first row whose `when` patterns all match decides; when one of
    /// its `needs` is missing the class is `Unknown`; when no row matches it is `Unknown`.
    pub fn classify(&self, facts: &[Fact]) -> Classification {
        for (i, row) in self.rows.iter().enumerate() {
            if !row.when.iter().all(|p| p.matches(facts)) {
                continue;
            }
            if let Some(missing) = row.needs.iter().find(|p| !p.matches(facts)) {
                return Classification {
                    class: Class::Unknown,
                    row: Some(i + 1),
                    why: match missing.op {
                        Op::Exists => format!("{} is not available", missing.key),
                        _ => format!("{missing} does not hold"),
                    },
                    own_text: false,
                };
            }
            let (why, own_text) = match &row.text {
                Some(t) => (t.to_string(), true),
                None => (default_why(row.class).to_string(), false),
            };
            return Classification {
                class: row.class,
                row: Some(i + 1),
                why,
                own_text,
            };
        }
        Classification {
            class: Class::Unknown,
            row: None,
            why: default_why(Class::Unknown).to_string(),
            own_text: false,
        }
    }
}

fn default_why(class: Class) -> &'static str {
    match class {
        Class::Green => "it has been tested on this system",
        Class::Yellow | Class::Unknown => "it has not been tested on this system",
        Class::Red => "it is known not to work on this system",
    }
}

fn row_from_json(v: &Value) -> Result<Row, String> {
    let Value::Object(items) = v else {
        return Err("a row must be a JSON object".into());
    };
    if let Some((k, _)) = items
        .iter()
        .find(|(k, _)| !matches!(k.as_str(), "class" | "when" | "needs" | "text"))
    {
        return Err(format!(
            "unknown key \"{k}\" (a row has class, when, needs and text)"
        ));
    }
    let class = match v.get("class") {
        Some(Value::String(s)) => Class::parse(s).ok_or_else(|| {
            format!("the class must be green, yellow, unknown or red, not \"{s}\"")
        })?,
        _ => return Err("the class is missing".into()),
    };
    let mut row = Row::new(class);
    row.when = patterns(v.get("when"), "when")?;
    row.needs = patterns(v.get("needs"), "needs")?;
    row.text = match v.get("text") {
        None => None,
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string().into()),
        Some(_) => return Err("text must be a sentence".into()),
    };
    Ok(row)
}

fn patterns(v: Option<&Value>, name: &str) -> Result<Vec<Pattern>, String> {
    let list = match v {
        None => return Ok(Vec::new()),
        Some(Value::Array(list)) => list,
        Some(_) => return Err(format!("{name} must be a list of patterns")),
    };
    if list.len() > MAX_PATTERNS {
        return Err(format!("{name} has more than {MAX_PATTERNS} patterns"));
    }
    list.iter()
        .map(|p| match p {
            Value::String(s) => Pattern::parse(s).map_err(|e| e.message),
            _ => Err(format!("{name} must be a list of patterns")),
        })
        .collect()
}
