# Agent smoke run on NodeGoat (2026-12-30)

Five fixed questions, one run each per seed, through `orion.agent.loop` with the default budget (`scripts/agent_smoke.py`). Not a quality gate.

- Model: local 4-bit MLX conversion of cached `unsloth/Qwen3.5-4B`, not the original `orion-lm-base` folder
- Sampling: temperature 0.7 (Orion's default), top_p 0.8 (Orion's default), top_k 20 (Orion's default)
- Context cap: 8000 tokens; the model's own reply limit: 1024
- Scan: `81d31afb8e4fe3138008175327db7de0a338f6e0`
- System prompt: 6937 characters, 1833 tokens

| question | seed | ended | steps | tools called | tool errors | missteps | citations grounded / ungrounded | prompt tokens (cached) | reply tokens | seconds | MLX peak MB |
|---|---|---|---|---|---|---|---|---|---|---|---|
| overview | 0 | answer | 1 | overview | 0 | 0 | 0 / 0 | 4106 (0) | 148 | 18.6 | 3791 |
| lookup | 0 | answer | 1 | find_function | 0 | 0 | 1 / 0 | 3817 (0) | 67 | 13.4 | 3752 |
| unguarded | 0 | answer | 1 | overview | 0 | 0 | 0 / 9 | 4070 (0) | 186 | 16.7 | 3791 |
| flow | 0 | answer | 6 | flow, flow, flow, flow, flow, flow | 5 | 0 | 0 / 0 | 14759 (0) | 201 | 46.2 | 3807 |
| read_code | 0 | answer | 1 | read_code | 0 | 0 | 1 / 0 | 4408 (0) | 181 | 17.9 | 3791 |
| overview | 1 | answer | 1 | overview | 0 | 0 | 0 / 0 | 4091 (0) | 167 | 16.7 | 3791 |
| lookup | 1 | answer | 1 | find_function | 0 | 0 | 1 / 0 | 3812 (0) | 72 | 12.2 | 3748 |
| unguarded | 1 | answer | 1 | overview | 0 | 0 | 0 / 0 | 4070 (0) | 113 | 14.3 | 3791 |
| flow | 1 | answer | 1 | flow | 0 | 0 | 2 / 0 | 4594 (0) | 108 | 15.6 | 3791 |
| read_code | 1 | answer | 1 | read_code | 0 | 0 | 1 / 0 | 4408 (0) | 147 | 16.0 | 3791 |
| overview | 2 | answer | 1 | overview | 0 | 0 | 0 / 0 | 4074 (0) | 80 | 14.0 | 3791 |
| lookup | 2 | answer | 1 | find_function | 0 | 0 | 1 / 0 | 3817 (0) | 73 | 13.3 | 3752 |
| unguarded | 2 | answer | 1 | overview | 0 | 0 | 0 / 8 | 4070 (0) | 122 | 14.6 | 3791 |
| flow | 2 | answer | 1 | flow | 0 | 0 | 2 / 0 | 4594 (0) | 119 | 16.1 | 3791 |
| read_code | 2 | answer | 1 | read_code | 0 | 0 | 1 / 0 | 4408 (0) | 175 | 18.5 | 3791 |

Prompt tokens are summed over the calls of a question; each call sends the whole prompt again, and the cached part of it is not computed again.
