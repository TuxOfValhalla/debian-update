//! Prints what the probe finds about this session, and the class of the session in a small example
//! matrix (`examples/desktop_matrix.json`, for a feature that captures the screen and draws an
//! overlay). Safe to run anywhere: without a display it shows `desktop.session = none`. It only reads;
//! it writes no log and touches no window.
//!
//! ```sh
//! cargo run -p norse-rustguard-desktop --example desktop_probe
//! ```

use norse_rustguard::Matrix;

const MATRIX: &str = include_str!("desktop_matrix.json");

fn main() {
    let found = norse_rustguard_desktop::probe();
    let facts = found.facts();
    for f in &facts {
        println!("{} = {} ({})", f.key, f.value, f.source);
    }
    let matrix = Matrix::from_json(MATRIX).expect("the example matrix is valid");
    println!(
        "class for screen capture with an overlay: {}",
        matrix.classify(&facts)
    );
    println!(
        "probe took {:.1} ms, identity found through {}",
        found.elapsed.as_secs_f64() * 1000.0,
        found.identity_method.unwrap_or("nothing")
    );
}
