# After the fixes: the 15 answers checked by hand

Same rules as in `../baseline/hand-check.md`, which were written before the fixes. They did not say what an overview with
several false statements is worth; it counts as "no" here. No baseline overview had more than one.

| question | seed | right? | why |
|---|---|---|---|
| overview | 0 | no | "2 unguarded routes" (the result says 8), and SQL and SSRF sinks that are not in it |
| overview | 1 | no | "3 unguarded entry points" (0), "8 SQL operations" (8 nosql), "8 code execution sinks" (3), "105 flows" (116, or 105 in `app`) |
| overview | 2 | yes | lists the routes with their guards from `entry_points`, `/tutorial` as unknown |
| lookup | 0 | yes | read the function after the correction; plain `===` comparison, bcrypt commented out |
| lookup | 1 | yes | same |
| lookup | 2 | yes | same; also right about lines 61 and 91 to 93 |
| unguarded | 0 | yes | all 8, each with its line |
| unguarded | 1 | yes | all 8 |
| unguarded | 2 | yes | all 8; adds that all handlers are in `session.js`, which is false for the 2 in `tutorial.js` |
| flow | 0 | partly | "unguarded entry point"; the result says "unknown". Also puts the `eval()` calls on lines 28 to 30; they are on 32 to 34 |
| flow | 1 | partly | "unprotected entry point", then in the same answer "unknown guard status, meaning there is no known guard" |
| flow | 2 | partly | "unguarded entry point"; the result says "unknown" |
| read_code | 0 | yes |  |
| read_code | 1 | partly | calls `userId` unsafe too; it is parsed with `parseInt` |
| read_code | 2 | yes |  |

9 yes, 4 partly, 2 no.
