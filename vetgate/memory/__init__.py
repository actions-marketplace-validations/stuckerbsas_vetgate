"""Session memory for coding agents: distill transcripts into typed, anchored, budget-loadable items.

Storage is plain JSONL (language- and tool-neutral). Pipeline: transcript -> events -> deterministic extractors ->
optional pluggable refiner (LLM) -> store (merge, contradiction flags) -> `show` (ranked, token-budgeted) / `check`
(re-verify anchors, expiry). Works without the code graph; uses it only to name the symbol around an anchor.
"""
