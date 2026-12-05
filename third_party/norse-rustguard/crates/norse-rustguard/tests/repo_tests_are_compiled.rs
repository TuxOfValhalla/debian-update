//! The unit tests in `src/*_tests.rs` are only compiled with `--cfg rustguard_repo_tests`, which the
//! repository's `.cargo/config.toml` sets. A `RUSTFLAGS` variable in the environment replaces that
//! setting and would skip them without a word; this test makes it fail instead.

#[test]
fn the_repository_unit_tests_are_compiled() {
    #[cfg(not(rustguard_repo_tests))]
    panic!(
        "the unit tests in src/*_tests.rs were not compiled: RUSTFLAGS replaces .cargo/config.toml; add --cfg rustguard_repo_tests to it"
    );
}
