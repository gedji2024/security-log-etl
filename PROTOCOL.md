# Protocol

Committed before the test scenarios were loaded into the database or scored. Results are reported whatever they are.

## Detection on labelled flows (CTU-13)

- **Unit:** one source address during one minute. Only addresses starting with `147.32.` (the university network)
  are kept, because the question is "which internal machine is infected?".
- **Label:** 1 if at least one flow of that minute has a label containing `Botnet`. All other minutes are 0. Most
  of these are "Background" traffic, which nobody verified as clean, so false alerts may be overestimated.
- **Development:** scenarios 46 and 52. **Test:** scenarios 47, 48 and 53. They are separate captures with other
  malware, except that the same few infected machines (same addresses) are reused.
- **Proposed rule:** number of distinct destinations that did not answer in the minute.
- **Baselines:** number of flows (main baseline), number of distinct destinations, bytes sent, random order.
- **Thresholds:** best F1 on the pooled development minutes, separately for each score, then frozen.
- **Primary metric:** average precision, mean of the three test scenarios. Secondary: precision, recall and F1 at
  the frozen threshold.
- **Intervals:** 95% percentile bootstrap, 2,000 samples of whole 5-minute blocks inside each scenario, same
  samples for all scores. They do not cover the variation between malware families or infected machines.
- **Decision:** the proposed rule is called better than the main baseline only if the interval of the difference
  in average precision is above 0.

What was already known when this was written: the number of botnet flows and the infected addresses of every
scenario (counted while choosing the files), and the development results, where the proposed rule has a LOWER mean
average precision than the number of flows (0.049 against 0.113). It was kept anyway: it is the hypothesis to test.

The OpenSSH, Linux and Apache logs have no labels: no accuracy is reported for them.

## Reliability

Content is compared with a SHA-256 of all business values of a clean load (`verify.py`). Success means: 0 rows
changed by a second run, 0 rows changed after losing the watermark, same content for a file that grows in three
steps, and no inconsistent state after killing the loader (SIGKILL) at 20 random moments (fixed seed for the
delays; the exact moment still depends on the machine).

## Indexes

Four queries fixed in `benchmark.py`, measured before and after creating the indexes in `04_indexes.sql`: median
of 15 warm-cache runs, logical reads from the actual plan. Size and load-time cost are reported too.
