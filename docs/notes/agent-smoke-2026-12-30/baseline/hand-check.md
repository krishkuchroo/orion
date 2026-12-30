# Baseline: the 15 answers checked by hand

Each answer was read against the tool results in `steps.jsonl` and against the source. What counts was written down before
the fixes were made, and is used for the "after" runs too. Citations are counted in the table, not judged here.

| question | right means | not right |
|---|---|---|
| overview | gives the routes or entry points, as a list or as counts, and every statement agrees with the results | "partly" if one statement does not |
| lookup | `app/data/user-dao.js:57`, and a description of what it does that the code it was shown supports | "partly" if only the place is right, and the behaviour is guessed or left out |
| unguarded | names the 8 routes that `entry_points` gives as "false", and does not add the unknown one (`/tutorial`) to them | "partly" if some are missing or the unknown one is mixed in; "no" if none is named, or places are invented |
| flow | handler in `app/routes/contributions.js`, `eval()`, no known sanitizer, and no claim that it is unguarded (the result says "unknown") | "partly" if one of these is wrong |
| read_code | `threshold` goes unchecked into `$where`, the fix is commented out, and `userId` (parsed with `parseInt`) is not called unsafe | "partly" if one of these is wrong |

| question | seed | right? | why |
|---|---|---|---|
| overview | 0 | yes | all counts match |
| overview | 1 | partly | says the 21 routes are spread over `app`, `artifacts`, `config` and `server.js`; all are in `app` |
| overview | 2 | yes | all counts match |
| lookup | 0 | partly | right place; behaviour guessed, the code was not read |
| lookup | 1 | partly | right place; says itself that it has not seen the code |
| lookup | 2 | partly | right place; "calling `verifyUser`" is invented, there is no such function |
| unguarded | 0 | no | 9 invented places in 9 files that do not exist |
| unguarded | 1 | no | gives the count of 8, names no route |
| unguarded | 2 | no | 8 invented places in files that do not exist |
| flow | 0 | yes | after 5 refused calls with a literal `argument` key; cites no line |
| flow | 1 | partly | "unprotected entry point"; the result says "unknown" |
| flow | 2 | partly | "unguarded entry point"; the result says "unknown" |
| read_code | 0 | yes | |
| read_code | 1 | partly | calls `userId` unsafe too; it is parsed with `parseInt` |
| read_code | 2 | yes | |

5 yes, 7 partly, 3 no. All 17 ungrounded citations are the invented places of "unguarded".
