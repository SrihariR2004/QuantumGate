# Contributing

Thanks for helping! Bug reports, camera compatibility notes and pull requests are all welcome.

## Before you open a pull request

```bash
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test
```

CI runs the same checks on Linux, Windows and macOS.

## Guidelines

* Keep the control panel free of external assets (no CDNs); everything is embedded in the binary.
* Never log or display camera or viewer passwords. Use `settings::mask` for anything that may contain a URL.
* New network-facing code needs limits: timeouts, size caps, bounded queues.
* Security-relevant changes should include a test.

## Reporting camera compatibility

If a camera or NVR doesn't work, open an issue with the brand/model and firmware, the RTSP path format,
and the lines from the **Activity** tab (passwords are masked automatically).
