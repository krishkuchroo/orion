# Agent smoke run on NodeGoat (2026-12-30)

Five fixed questions, one run each, through `orion.agent.loop` with the default budget (`scripts/agent_smoke.py`). Not a quality gate.

- Model: local 4-bit MLX conversion of cached `unsloth/Qwen3.5-4B`, not the original `orion-lm-base` folder
- Sampling: {'temperature': 1.0, 'top_p': 0.95, 'top_k': 0}, seed 0
- Context cap: 8000 tokens; the model's own reply limit: 1024
- Scan: `81d31afb8e4fe3138008175327db7de0a338f6e0`
- Model load: 5.2 s, MLX peak 2258 MB

| question | ended | steps | tools called | tool errors | missteps | citations grounded / ungrounded | prompt tokens (cached) | reply tokens | seconds | MLX peak MB |
|---|---|---|---|---|---|---|---|---|---|---|
| overview | answer | 0 | none | 0 | 0 | 0 / 0 | 1859 (0) | 24 | 5.6 | 3678 |
| lookup | answer | 1 | find_function | 0 | 0 | 1 / 0 | 3817 (0) | 81 | 12.1 | 3752 |
| unguarded | answer | 1 | overview | 1 | 1 | 0 / 0 | 6183 (0) | 1119 | 49.8 | 3791 |
| flow | answer | 1 | flows | 0 | 0 | 1 / 0 | 5259 (0) | 133 | 18.3 | 3791 |
| read_code | answer | 1 | read_code | 0 | 0 | 1 / 0 | 4408 (0) | 174 | 17.2 | 3791 |

Prompt tokens are summed over the calls of a question; each call sends the whole prompt again, and the cached part of it is not computed again.
## What happened

Written by hand after the run. Nothing was tuned, and no question was run twice.

- **The loop works end to end with a real model.** It loaded, three tool calls ran (`find_function`, `flows`,
  `read_code`), every question ended in a defined state, and nothing crashed.
- **"answer" in the table only says how the loop stopped.** Read against the source, by hand:

| question | what the answer is worth |
|---|---|
| overview | No answer. The model said what it was going to look up and called nothing; prose ends a run, so that was the answer. |
| lookup | Right place (`app/data/user-dao.js`, line 57). What the function does is guessed from its name: the code was not read. |
| unguarded | No answer. The model says it cannot see the repository. Its call `{"action":"overview","argument":""}` was refused by the tool. The next reply was 1,024 tokens (its limit) of thinking aloud, with an invented result in it, and counted as a misstep. |
| flow | Partly wrong. Place, `eval()` and `sanitized: false` match the result. "Unguarded" does not: the tool said `guarded: "unknown"`, and `app/routes/index.js:52` has `isLoggedIn`. The `eval()` calls are on lines 32 to 34; line 28, which the graph gives, is where the handler starts. |
| read_code | Right: `threshold` goes into `$where` on line 78, and the fix above it is commented out. |

- **All 3 citations are grounded, and one of them supports a wrong claim.** The check says the model was shown the place, not
  that what it says about it is true. Places written as "at line 57" or "line 28" away from the path are not counted.
- **The model wrote the key `argument` literally in both calls of "unguarded".** The prompt shows the call format as
  `{"action":"<tool>","<argument>":<value>}`, which may be where it comes from.
- **No prompt tokens were reused between the turns of a question.** The chat template ends a new prompt with an empty
  `<think>` block and leaves that block out once the reply is history, so the second prompt does not continue the
  first (checked with the tokenizer). Every turn computes the whole prompt again.
- **Sampling was the adapter's fallback**, temperature 1.0 and top_p 0.95, because the folder has no
  `generation_config.json`. One run at that temperature says little about how often any of this happens.

## The model folder

Converted offline from the Hugging Face cache (snapshot `3764fa359b9082ea5a1e4a5e3ac3aaf6e9671636`) with mlx-lm 0.32.2
and mlx 0.32.4: 4 bits, group size 64, mode affine, the settings in the `config.json` of `orion-lm-base`; 4.503 bits per
weight overall. All 924 tensor names, the total size (2,367,124,992 bytes) and the parameter count (4,205,749,760) match
the index of `orion-lm-base`, and `config.json`, `tokenizer.json` and the chat template are identical. That index lists no
shapes and the original weights are gone, so shapes and values could not be compared.
