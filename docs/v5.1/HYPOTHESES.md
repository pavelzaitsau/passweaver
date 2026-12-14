# V5.2 hypotheses

Test Late-PRINCE and EarlyMix-120 as separate changes. Claude CLI and Gemini through `agy` selected both variants during two review rounds. Saved results support cheap tests. No run has measured either variant yet.

## Test setup

The [V5.1 results](report/RESULTS.md) use 852 reused records across 814 network names. These records guided earlier work. They can reject weak variants but cannot prove performance on new networks.

Each generator family has saved candidate positions called family ranks. The analytic scheduler can test weight changes without generating candidates again. Final acceptance uses a new holdout.

Fix each variant and its main result before reviewing the output. Measure gained and lost matches against V5.1 at every checkpoint. Group statistical resamples by exact SSID.

## Late-PRINCE

Late-PRINCE moves one weight unit from V3 continuation to PRINCE after 30 minutes.

### Change

- Keep the 10-minute V3 prefix unchanged.
- Keep the `4:2:1:1` weights through 30 minutes.
- Use `3:2:1:2` weights after 30 minutes.
- Set the stage boundary from the candidate total at 30 minutes.
- Keep every family cursor across the boundary. A cursor reset skips or repeats candidates.

The output through 30 minutes stays identical to V5.1. Any earlier difference is an implementation error.

### Reason

The PRINCE control gain rises from 6 matches at 30 minutes to 18 matches at 2 hours. V3 adds 4 matches over the same interval. These figures support a test of extra PRINCE capacity. They do not show that extra PRINCE capacity improves coverage.

### Risk

V3 continuation can still contain late matches. A smaller V3 share can replace those matches with weaker candidates.

### Test and acceptance

The main result is matched records at 2 hours. Compare paired gains and losses with V5.1 at 1 hour and 2 hours.

Advance the variant when it has a positive net gain and no statistically significant loss at 1 hour. Confirm the result on the new holdout.

## EarlyMix-120

EarlyMix-120 starts weighted mixing after 2 minutes instead of 10 minutes.

### Change

- Keep the 2-minute V3 prefix unchanged.
- Use `6:2:1:1` weights from 2 to 10 minutes.
- Restore the current `4:2:1:1` weights after 10 minutes.
- Test early `4:2:1:1` weights as one fixed control.
- Keep every family cursor across stage boundaries.

The output through 2 minutes stays identical to V5.1. Any earlier difference is an implementation error.

### Reason

V3 adds only 2 matches between 2 and 10 minutes. Earlier mixing can move some current 30-minute gains to earlier checkpoints.

### Risk

The new schedule changes family consumption through the full run. Early gains can come with losses at 30 minutes or 2 hours.

### Test and acceptance

The main result is matched records at 10 minutes. Compare paired gains and losses with V5.1 at every later checkpoint.

Advance the variant when it has a positive net gain at 10 minutes and no statistically significant late loss. The holdout passes when 10-minute coverage improves and the 2-hour result stays within a margin fixed before the holdout review.

## Deferred work

- **Rank fusion:** Source ranks have different scales. The change also needs new family ranks for pairs and masks.
- **Global duplicate filtering:** Measure duplicates first. A stateful cross-family filter breaks the current analytic index.
- **Context priorities:** Current records lack country, venue, and address fields.
- **PCFG:** Test this generator after scheduler work and collect independent evaluation data first.

Test Late-PRINCE first. Test EarlyMix-120 independently. Combine the changes only after separate reviews.
