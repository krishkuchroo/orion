# Agent smoke run on NodeGoat (2026-12-30)

Five fixed questions, one run each per seed, through `orion.agent.loop` with the default budget (`scripts/agent_smoke.py`). Not a quality gate.

- Model: local 4-bit MLX conversion of cached `unsloth/Qwen3.5-4B`, not the original `orion-lm-base` folder
- Sampling: temperature 0.7 (Orion's default), top_p 0.8 (Orion's default), top_k 20 (Orion's default)
- Context cap: 8000 tokens; the model's own reply limit: 1024
- Scan: `81d31afb8e4fe3138008175327db7de0a338f6e0`
- System prompt: 7860 characters, 2094 tokens

| question | seed | ended | steps | tools called | tool errors | missteps | citations grounded / ungrounded | prompt tokens (cached) | reply tokens | seconds | MLX peak MB |
|---|---|---|---|---|---|---|---|---|---|---|---|
| overview | 0 | answer | 1 | overview | 0 | 1 | 0 / 0 | 7237 (0) | 125 | 27.0 | 3791 |
| lookup | 0 | answer | 2 | find_function, read_function | 0 | 1 | 1 / 0 | 9566 (0) | 195 | 35.9 | 3791 |
| unguarded | 0 | answer | 1 | entry_points | 0 | 1 | 8 / 0 | 8107 (0) | 277 | 34.4 | 3798 |
| flow | 0 | answer | 1 | flow | 0 | 1 | 2 / 0 | 8316 (0) | 206 | 30.9 | 3791 |
| read_code | 0 | answer | 1 | read_code | 0 | 1 | 1 / 0 | 7930 (0) | 251 | 31.3 | 3791 |
| overview | 1 | answer | 1 | overview | 0 | 0 | 0 / 0 | 4596 (0) | 112 | 16.3 | 3791 |
| lookup | 1 | answer | 2 | find_function, read_function | 0 | 1 | 1 / 0 | 9580 (0) | 212 | 32.5 | 3796 |
| unguarded | 1 | answer | 1 | entry_points | 0 | 1 | 2 / 0 | 8072 (0) | 185 | 27.3 | 3791 |
| flow | 1 | answer | 1 | flow | 0 | 1 | 2 / 0 | 8337 (0) | 248 | 30.1 | 3791 |
| read_code | 1 | answer | 1 | read_code | 0 | 1 | 1 / 0 | 7956 (0) | 291 | 30.5 | 3791 |
| overview | 2 | answer | 1 | entry_points | 0 | 1 | 0 / 0 | 10442 (0) | 327 | 39.1 | 4018 |
| lookup | 2 | answer | 2 | find_function, read_function | 0 | 1 | 1 / 0 | 9574 (0) | 185 | 30.4 | 3791 |
| unguarded | 2 | answer | 1 | entry_points | 0 | 1 | 2 / 0 | 8101 (0) | 228 | 27.8 | 3791 |
| flow | 2 | answer | 1 | flow | 0 | 1 | 2 / 0 | 8324 (0) | 222 | 28.7 | 3791 |
| read_code | 2 | answer | 1 | read_code | 0 | 1 | 1 / 0 | 7976 (0) | 331 | 31.0 | 3791 |

Prompt tokens are summed over the calls of a question; each call sends the whole prompt again, and the cached part of it is not computed again.
