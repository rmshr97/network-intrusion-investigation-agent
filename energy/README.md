# H2 · Energy and quality (primary)

The [reproduction instructions](../README.md) install CodeCarbon 3.3.3 in a dedicated Windows environment, start the local inference service and run the validation pilot or a new paired study. The dedicated environment keeps the RF dependency versions fixed.

## Counter and measurement interval

The [Windows EMI reader](emi.py) samples `RAPL_Package0_PKG`. Its probe requires three positive counter increments and checks the backend. The acquisition boundary covers submission through validation, including tool execution. Model acquisition, training, service startup and synthetic warm-up are outside the interval. The [held-out log](../submission/resource-log.json) retains the original counter values, monotonic times, status and available resource measurements.

Energy in joules equals the difference in picowatt-hours multiplied by 3.6 × 10⁻⁹. The reader cross-checks this against CPU kilowatt-hours multiplied by 3,600,000. It rejects invalid channels, stalled or decreasing counters, clock drift and implausible power. The package channel already includes overlapping subdomains. Summing PP0 or PP1 with it would double-count energy.

## Interpretation

These readings include background CPU use and exclude display, storage and power-supply losses. They cannot isolate an individual request or establish whole-machine savings. The study used mains power and a stable Balanced power plan for the paired measurements. CPU activity and differences in run order remain potential confounders.

The H2 comparison averages the three complete pairs in [the reduced scope](../reduced.json). Attempt 01A lacked a valid increment and 05B lacked a resource record. No missing value was replaced by zero. The [pilot observations](../submission/pilot-resources.jsonl) are separate from the held-out analysis.

## Measurement limitations

The unmetered validation pilot supported a sensitivity calculation based on mean CPU utilisation. Its result depends on the assumed power curve and averaging interval. H2 uses only measured CPU package energy. Neither utilisation estimates nor a later sensor log can recover missing counter readings.
