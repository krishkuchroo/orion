# Agent smoke run on NodeGoat: before and after one round of fixes (2026-12-30)

Five fixed questions with a real local model, through `orion.agent.loop` with the default budget
(`scripts/agent_smoke.py`). Not a quality gate. No run was repeated, and nothing was changed after the last one.

- Model: local 4-bit MLX conversion of cached `unsloth/Qwen3.5-4B`, not the original `orion-lm-base` folder
- Scan: `81d31afb8e4fe3138008175327db7de0a338f6e0`
- Sampling, both times: temperature 0.7, top_p 0.8, top_k 20, seeds 0, 1, 2. These are Orion's defaults: neither the model folder
  nor the cached original has a `generation_config.json`. They are the model card's values for non-thinking mode, which is how
  Orion runs it. The card's presence penalty of 1.5 is not applied, because the local wrapper has no such setting.
- System prompt with the task: 1833 tokens before, 2094 after (6,937 and 7,860 characters)

"Before" has only the sampling fixed (commit b69a8c4). "After" adds the three fixes of commit 60d9d8d: a run ends only on a
final, every tool has a real example call, and "unknown" is worded so that it is not "unguarded".

## Both tables side by side

The first six result columns are before, the last six after. "Right?" was judged by hand, with rules written down before the
fixes: `agent-smoke-2026-12-30/baseline/hand-check.md` and `after/hand-check.md`. "Cited g/u" is grounded/ungrounded citations.
All 30 runs ended with an answer and none with an error. MLX peak memory was 3,748 to 4,018 MB. The full tables and raw logs are
in the two folders.

| question | seed | right? | tools | missteps | cited g/u | tokens in/out | s | right? | tools | missteps | cited g/u | tokens in/out | s |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| overview | 0 | yes | overview | 0 | 0/0 | 4106/148 | 18.6 | no | overview | 1 | 0/0 | 7237/125 | 27.0 |
| overview | 1 | partly | overview | 0 | 0/0 | 4091/167 | 16.7 | no | overview | 0 | 0/0 | 4596/112 | 16.3 |
| overview | 2 | yes | overview | 0 | 0/0 | 4074/80 | 14.0 | yes | entry_points | 1 | 0/0 | 10442/327 | 39.1 |
| lookup | 0 | partly | find_function | 0 | 1/0 | 3817/67 | 13.4 | yes | find_function, read_function | 1 | 1/0 | 9566/195 | 35.9 |
| lookup | 1 | partly | find_function | 0 | 1/0 | 3812/72 | 12.2 | yes | find_function, read_function | 1 | 1/0 | 9580/212 | 32.5 |
| lookup | 2 | partly | find_function | 0 | 1/0 | 3817/73 | 13.3 | yes | find_function, read_function | 1 | 1/0 | 9574/185 | 30.4 |
| unguarded | 0 | no | overview | 0 | 0/9 | 4070/186 | 16.7 | yes | entry_points | 1 | 8/0 | 8107/277 | 34.4 |
| unguarded | 1 | no | overview | 0 | 0/0 | 4070/113 | 14.3 | yes | entry_points | 1 | 2/0 | 8072/185 | 27.3 |
| unguarded | 2 | no | overview | 0 | 0/8 | 4070/122 | 14.6 | yes | entry_points | 1 | 2/0 | 8101/228 | 27.8 |
| flow | 0 | yes | flow x6 (5 refused) | 0 | 0/0 | 14759/201 | 46.2 | partly | flow | 1 | 2/0 | 8316/206 | 30.9 |
| flow | 1 | partly | flow | 0 | 2/0 | 4594/108 | 15.6 | partly | flow | 1 | 2/0 | 8337/248 | 30.1 |
| flow | 2 | partly | flow | 0 | 2/0 | 4594/119 | 16.1 | partly | flow | 1 | 2/0 | 8324/222 | 28.7 |
| read_code | 0 | yes | read_code | 0 | 1/0 | 4408/181 | 17.9 | yes | read_code | 1 | 1/0 | 7930/251 | 31.3 |
| read_code | 1 | partly | read_code | 0 | 1/0 | 4408/147 | 16.0 | partly | read_code | 1 | 1/0 | 7956/291 | 30.5 |
| read_code | 2 | yes | read_code | 0 | 1/0 | 4408/175 | 18.5 | yes | read_code | 1 | 1/0 | 7976/331 | 31.0 |
| **all** | | **5 yes, 7 partly, 3 no** | | 0 | 10/17 | 73098/1959 | 264.1 | **9 yes, 4 partly, 2 no** | | 14 | 24/0 | 124114/3395 | 453.2 |

## What changed

- **Better: "unguarded" went from 0 to 3 right, "lookup" from 0 to 3.** The 17 invented places in the "unguarded" answers are gone.
  In "lookup" the correction made the model read the function instead of guessing.
- **Better: no refused calls** (5 before, all with a literal `argument` key).
- **Not fixed: "unknown" is still called "unguarded".** "Flow" went from 1 right and 2 partly to 3 partly, with
  "unknown (could be guarded)" in the result and a line about it in the prompt.
- **Worse: "overview" went from 2 right to 1.** Two answers have several false counts; the result had the
  right ones. The written rules did not cover several false statements in one overview; I counted that as "no".
- **Slower: 453 s against 264 s, and 1.7 times the prompt tokens.** In 14 of 15 runs the model first answered in prose, was corrected,
  and then sent a final. A second prose reply in a row would
  have ended the run with an error; that did not happen.

Read the numbers with care: there are 3 seeds for each question, and the three fixes were measured together, so nothing here says
which of them did what. The example call shown for `entry_points`, `{"kind":"route"}`, is also close to what "unguarded" needs.

## Known limits of the base 4B model

- It answers in prose first, although the prompt says that prose does nothing, and nearly always needs one correction.
- It reports "unknown" as "unguarded" or "unprotected".
- It gets numbers wrong that are in front of it, and adds categories that are not there.
- It calls a value unsafe that is checked (`userId`, once before and once after).
- A grounded citation can back a wrong claim: all "flow" citations are grounded, and those answers are partly wrong.
- It writes places as "`file` line 30" or "lines 30, 33, 34"; only the first number of such a list is checked.

## The first single run

Made before the sampling was fixed, at temperature 1.0. Its logs are directly in `agent-smoke-2026-12-30/`.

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
### What happened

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

### The model folder

Converted offline from the Hugging Face cache (snapshot `3764fa359b9082ea5a1e4a5e3ac3aaf6e9671636`) with mlx-lm 0.32.2
and mlx 0.32.4: 4 bits, group size 64, mode affine, the settings in the `config.json` of `orion-lm-base`; 4.503 bits per
weight overall. All 924 tensor names, the total size (2,367,124,992 bytes) and the parameter count (4,205,749,760) match
the index of `orion-lm-base`, and `config.json`, `tokenizer.json` and the chat template are identical. That index lists no
shapes and the original weights are gone, so shapes and values could not be compared.
