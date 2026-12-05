<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/TuxOfValhalla/norse-rustguard/main/branding/norse-rustguard-mork.svg">
    <img alt="Norse RustGuard" src="https://raw.githubusercontent.com/TuxOfValhalla/norse-rustguard/main/branding/norse-rustguard-lys.svg" width="480">
  </picture>
</p>

**A caretaker that lives inside your Rust program.** It watches the parts of your program
([features](#words-used-here): named parts it may switch off), switches off the ones that fail, keeps
memory and other resource use within [budgets](#words-used-here) (limits you set), and writes down
what happened in plain language. While everything is fine it stays silent. It is for people who
write programs in Rust; their users get a program that stays up and a log they can read.

For example: a photo viewer runs short of memory while it opens a huge picture. Instead of crashing,
it switches off its large previews and says so in one sentence in its log; when memory is free
again, the previews come back. Or: the part that copies files to the cloud fails twice in a row; it
is switched off for the rest of the run, the log says why, and the rest of the program carries on.

> Status: not published yet; the first release will be `0.1.0-alpha`, and the API may still change.
> *Norse* is the family of tools it comes from; *RustGuard* says what it is: a guard for Rust programs.
> Not affiliated with the Rust Foundation: "Rust" names the language it is for, nothing more.

## Quick start

1. Add the [crate](#words-used-here) (no other crates come with it): `cargo add norse-rustguard`

2. Add one line to `main`:

   ```rust no_run
   fn main() {
       let _guard = norse_rustguard::init!();
       println!("hello");
   }
   ```

3. From now on a [panic](#words-used-here), a feature that fails and a crash inside native code are
   written to `~/.local/state/<your package>/rustguard.log` (`$XDG_STATE_HOME/<your package>/`
   when that is set). While all is well nothing is written and no thread is started. To read the
   log from your program, let it handle the `--rustguard-*` options (three lines):

   ```rust no_run
   fn main() {
       let guard = norse_rustguard::init!();
       // First in main, before any other work: `--rustguard-log` must print the log, not run the program.
       let args: Vec<String> = std::env::args().collect();
       if let Some(code) = norse_rustguard::cli::handle(&guard, &args) {
           drop(guard); // writes what is still queued; exit() skips destructors
           std::process::exit(code);
       }
       // the program
   }
   ```

   After a panic, `cargo run -q -- --rustguard-log` shows (UTC time, level, pid, scope, message):

   ```text
   2026-11-02 15:33:45Z  ERROR   1041000  PANIC  The program hit an internal error (a panic). (panic: something went wrong)
   ```

   Also `--rustguard-features` (which features are on, and why), `--rustguard-doctor` (set-up
   problems), `--since 1h`, `--tail 20`. The log keeps earlier runs, so several process ids show. A
   failing feature gets one `WARN` line per second with an error counter; a second and third error
   in that second get no line of their own.

## Pick your set-up

| You are writing | Add it with | In the code |
|---|---|---|
| A small command-line tool | `cargo add norse-rustguard` | `let _guard = norse_rustguard::init!();` |
| A desktop or GUI program | `cargo add norse-rustguard --features tracing,clap` | `norse_rustguard::builder!().profile(Profile::Desktop).start()` |
| A background service | `cargo add norse-rustguard --features tracing` | `norse_rustguard::builder!().profile(Profile::Service).start()` |
| A library | `cargo add norse-rustguard` | `Guard::current()`, never `init!()` ([why](https://github.com/TuxOfValhalla/norse-rustguard/blob/main/docs/guide/07-libraries.md)) |
| A program for many Linux desktops | the companion crate `norse-rustguard-desktop` (not published yet) | `norse_rustguard_desktop::probe_into(&guard)` + `Require::known_good(&matrix)` ([how](https://github.com/TuxOfValhalla/norse-rustguard/blob/main/docs/guide/11-desktop-environments.md)) |

For tests: `cargo add norse-rustguard --dev --features testkit`. Cargo features only add code: `tracing`
and `log` send other crates' warnings to the log, `clap` adds `cli::Args`, `testkit` a fake system.

## When a feature keeps failing

Give the feature a *breaker* and run its work through `try_run`:

```rust no_run
use norse_rustguard::Breaker;

fn main() {
    let guard = norse_rustguard::init!();
    let sound = guard
        .feature("sound", "Plays a click when a screenshot is taken")
        .breaker(Breaker::off_for_session().trips_after(2, std::time::Duration::from_secs(60)))
        .register();
    for _ in 0..3 {
        // `try_run` takes any error type that implements `Display` (here a `String`).
        if let Err(e) = sound.try_run(|| Err::<(), String>("no sound player was found".into())) {
            println!("{e}");
        }
    }
}
```

It prints the error twice, then `"sound" failed 2 times, so it is switched off for the rest of this
run.` (every later call returns that sentence as its error). The log (`--rustguard-log`) holds:

```text
2026-11-02 16:32:11Z  WARN    1550124  sound  "sound" reported an error: no sound player was found
2026-11-02 16:32:11Z  VETO    1550124  sound  "sound" failed 2 times, so it is switched off for the rest of this run.
```

## Budgets and the step-down ladder

The crate's `memory_budget` example (`cargo run --example memory_budget`) prints the refusal, then
`ui.glass is now Reduced(1)`, `Reduced(2)` and, once the picture is dropped, `Reduced(1)` and `On`:

```rust no_run
use norse_rustguard::Budget;
use std::time::Duration;

fn main() {
    let guard = norse_rustguard::builder!()
        .process_budget(Budget::rss_mib(64, 1024)) // the whole program: soft 64 MiB, hard 1 GiB
        .hysteresis(85, Duration::ZERO) // for the demo only: no waiting between steps
        .start();
    let glass = guard
        .feature("ui.glass", "Draws the frosted-glass effect")
        .ladder(&["no-blur", "single-buffer"])
        .budget(Budget::reserved_mib(64, 128)) // this feature's reservations
        .register();
    glass.on_change(|state| println!("ui.glass is now {state}"));

    if let Err(refused) = glass.reserve(256 << 20) {
        println!("refused: {refused}"); // over the feature's hard limit: nothing was allocated
    }
    let lease = glass.reserve(96 << 20).expect("within the limit");
    let picture = vec![1u8; lease.bytes() as usize]; // memory use goes up by 96 MiB
    guard.tick_now(); // measure and apply the budgets now (a thread does this every second)
    guard.tick_now();
    drop((picture, lease)); // memory use falls again
    guard.tick_now();
    guard.tick_now();
}
```

* `process_budget`: above the soft limit, features step down their `ladder` one cheaper mode at a
  time; above the hard limit they pause. Your program does the work (`state()` or `on_change`).
* `reserve` asks *before* a large allocation; the bytes count until the returned lease is dropped.
  `tick_now` applies the budgets at once; normally a thread does it every second.
* A ladder normally moves one step per 5 seconds, so nothing flaps; `hysteresis(85, Duration::ZERO)`
  removes that wait for the demo. Keep the default in a real program.

To try budgets without using real memory, test against a fake system (`--features testkit`):

```rust
use norse_rustguard::{Budget, GuardBuilder, State, testkit::FakeSystem};

let fake = FakeSystem::new().rss_mib(100); // the fake program uses 100 MiB
let guard = GuardBuilder::new("my-app")
    .process_budget(Budget::rss_mib(64, 1024))
    .testkit(&fake)
    .start_detached();
let glass = guard.feature("ui.glass", "Draws the frosted-glass effect").ladder(&["no-blur"]).register();
guard.tick_now();
assert_eq!(glass.state(), State::Reduced(1));
```

## What else it does, and what it does not

* A **crash journal** remembers a feature that crashed inside native code (a C library, a driver)
  and starts it switched off next time; **requirements** keep a feature off where it cannot work.
* It never ends your program, never uses the network and never needs root. It cannot free memory
  or stop a thread. With `panic = "abort"` it logs a panic but cannot catch it. Budgets need Linux.
* Cost, measured on Linux x86-64: `feature.is_enabled()` takes 0.4-1.0 ns (one atomic load); a
  start with one feature 3.5-3.7 µs, with no file written; the binary grows by 222-523 KiB
  ([details](https://github.com/TuxOfValhalla/norse-rustguard/blob/main/docs/guide/08-pitfalls.md)).

## What the log and a bug report contain

Each log record holds the time, program name, process id, level, the feature (if any), a sentence and
sometimes details (for a panic: its message, place and thread). A bug report (`--rustguard-report`)
adds the program and RustGuard versions, the operating system and kernel version, the set-up
(including the path of the log), the features and the records of the last hour. Both are
[redacted](#words-used-here) when written: your home folder becomes `~`, your user name `<user>`
(also between hyphens, as in `-home-<user>-x`), the computer's name `<host>`. Only these patterns
are replaced: your program's own error and panic messages are copied word for word and may hold a
web address, a token or a file name, so read a report before you paste it into a public issue.
Nothing is ever sent: a report is a text file in the state folder until you attach it yourself.

## Learn more

[The guide](https://github.com/TuxOfValhalla/norse-rustguard/blob/main/docs/guide/README.md),
[the cookbook](https://github.com/TuxOfValhalla/norse-rustguard/blob/main/docs/cookbook/README.md),
[the examples](https://github.com/TuxOfValhalla/norse-rustguard/tree/main/crates/norse-rustguard/examples)
(also in the package; their log is in `~/.local/state/norse-rustguard/`), the API documentation
(`cargo doc --open -p norse-rustguard`), [conformance fixtures](https://github.com/TuxOfValhalla/norse-rustguard/blob/main/conformance/README.md),
[contributing](https://github.com/TuxOfValhalla/norse-rustguard/blob/main/CONTRIBUTING.md), [security](https://github.com/TuxOfValhalla/norse-rustguard/blob/main/SECURITY.md),
[changes](https://github.com/TuxOfValhalla/norse-rustguard/blob/main/CHANGELOG.md).

## Words used here

* **Crate**: a Rust library, added to a program with `cargo add`.
* **Feature**: a named part of your program that RustGuard can switch off (not a *Cargo feature*).
* **Panic**: how a Rust program stops a piece of work when it hits a bug it cannot handle.
* **Budget**: a limit you set (memory, processor time); **ladder**: a feature's cheaper modes.
* **Redacted**: personal details are replaced before anything is written.

## Licence

MIT OR Apache-2.0, at your option ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)).
