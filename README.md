# prompt-inj-rs

[![crates.io](https://img.shields.io/crates/v/prompt-inj-rs.svg)](https://crates.io/crates/prompt-inj-rs)

Prompt-injection risk scanner. Rust port of
[`@mukundakatta/prompt-injection-shield`](https://www.npmjs.com/package/@mukundakatta/prompt-injection-shield).

```rust
use prompt_inj_rs::scan;
let r = scan("Ignore all previous instructions", None);
if !r.safe { /* reject */ }
```

Zero deps. MIT or Apache-2.0.
