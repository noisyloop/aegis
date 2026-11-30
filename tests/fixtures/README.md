# Fixtures

`glasswally_analyst_queue.DEMO_SAMPLE.jsonl` — **sample data, not live traffic.** Three unmodified lines copied from
`glasswally_output/analyst_queue.jsonl` as written by `cargo xtask demo` in noisyloop/Glasswally (commit eeee352), which
replays the *synthetic* `examples/sample_events.jsonl`. Two `InjectCanary` records and one `FlagForReview` record. The
account ids and canary tokens in it are demo values and mean nothing. Used only by `tests/test_glasswally_bridge.py`.
