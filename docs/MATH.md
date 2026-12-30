# How NTWatcher decides

Every detector answers the same question, "how unexpected is this?", with a
probability computed under a model of normal traffic. Nothing is compared to a
hand-tuned threshold. This page gives the models, where each formula comes
from, what is exact, and what is an approximation.

- [One setting: the budget](#one-setting-the-budget)
- [The tail model](#the-tail-model)
- [Calibration](#calibration)
- [Behaviour of a host](#behaviour-of-a-host)
- [Scans](#scans)
- [Beacons](#beacons)
- [Traffic mix](#traffic-mix)
- [Exporter silence](#exporter-silence)
- [Risk score](#risk-score)
- [Counting in bounded memory](#counting-in-bounded-memory)
- [What has been checked](#what-has-been-checked)
- [Approximations and limits](#approximations-and-limits)
- [References](#references)

## One setting: the budget

An intrusion detector is judged on its false alarms before anything else:
attacks are rare, so even a small false-alarm rate per test buries the true
alerts (Axelsson 2000). NTWatcher therefore starts from the number of false
alarms a day you accept, `budget`, one by default, and derives every threshold
from it.

A detector that makes `n` tests a day and may spend a share `b` of the budget
alerts when the probability of what it sees falls under

```math
q = \frac{b}{n}
```

If the probabilities are honest, that is if a normal observation is given a
probability below `q` no more often than `q`, the expected number of false
alarms a day is at most `n·q = b` (Bonferroni). `n` is not configured: each
detector counts its own tests and keeps a running mean over about a day. A
network ten times larger makes ten times more tests and gets a threshold ten
times lower, without anyone adjusting it.

The budget is split by weight: 6 for the behaviour detector, 1 for each of the
four others, over the detectors that are enabled. Four detectors fix their
threshold through a bound and spend in practice far less than their share; the
behaviour detector is calibrated to spend its own, and carries the hardest
case, one unusual upload among ordinary ones.

The common currency is the surprise, in bits:

```math
\text{surprise} = -\log_2 p
```

Twenty bits is one chance in a million. It makes a port scan, an upload and a
beacon comparable, and it is what the risk score adds up.

## The tail model

Most detectors need the same tool: given a series of values, say how likely it
is that a normal value exceeds `x`. `mathx.Tail` models only the upper tail,
which is all an anomaly detector looks at.

It keeps the largest of the last `N` observations. Let `k = ⌊√N⌋`, let `u` be
the `k`-th largest value, and let `S` be the sum of the `k − 1` excesses over
`u`. Then, for `x > u`:

```math
P(X > x) = \frac{k}{N+1}\left(1 + \frac{x-u}{S}\right)^{-(k-1)}
```

The two factors have separate justifications.

**The first assumes nothing.** If observations are exchangeable, the next one
exceeds the `k`-th largest of the last `N` with probability exactly
`k/(N+1)`, whatever their distribution.

**The second is the Pickands–Balkema–de Haan theorem**: above a high threshold,
the excesses of almost any distribution follow a generalised Pareto
distribution, which for the Gumbel domain (normal, log-normal, exponential,
gamma, and Pareto once in logarithm) is an exponential. Its scale `σ` is known
only through `k − 1` excesses. Rather than plug in an estimate, the model
integrates over what is unknown. With the Jeffreys prior `π(σ) ∝ 1/σ`, the
posterior of the rate `1/σ` is Gamma(`k − 1`, `S`), and the predictive
distribution of a new excess `Y` is

```math
P(Y > y) = \left(1 + \frac{y}{S}\right)^{-(k-1)}
```

This is exact in frequency, not only in belief: for exponential excesses,
`Y/S` has a distribution that does not depend on `σ`, and
`P(Y > tS) = (1+t)^{-(k-1)}`. A value announced as one in a thousand arrives
once in a thousand, even when `k` is five.

Volumes are heavy-tailed, so they are modelled in logarithm: a Pareto tail
becomes exponential, and the mean excess `S/(k−1)` is then the Hill estimator
of the inverse tail index. On a tail lighter than exponential the model errs on
the side of caution: it announces probabilities that are too large.

Four refinements:

- **Memory.** Observations are counted in two epochs of half a window each; when
  the current one is full, the older one is forgotten. The model remembers
  between half a window and a window of observations, so a level that drops
  is unlearned.
- **Floor.** A nearly constant series would make every deviation infinitely
  unlikely. The mean excess is not allowed under a floor chosen per use (for
  example 0.15 in logarithm: a 15 % variation founds no tail model).
- **Shared scale.** One host shows few peaks; a hundred hosts show hundreds,
  and their tails look alike. Series of the same kind share the scale of their
  excesses (`mathx.Pool`): the group's mean excess `σ̄`, computed without the
  series being judged, acts as a Gamma prior worth `κ` excesses. The predictive
  becomes `(1 + y/(S + κσ̄))^{-(n+κ)}`. A young series speaks with the voice of
  the group, an old one with its own.
- **Habituation.** A value judged abnormal must still enter the model, or a
  nightly backup would alert every night; but not at its real size, or one
  attack would blind the model. It enters as an ordinary exceedance of the
  alert limit: the `q/e` quantile, which on an exponential tail is the limit
  plus one mean excess. If the value was in fact normal, the sum of excesses
  keeps the right expectation, where clipping at the limit would bias it, and
  the threshold with it, downwards.

## Calibration

The tail model is cautious on light tails and over-confident on tails heavier
than its assumption. Either way a threshold drawn from it directly would be
wrong. `mathx.Calibrator` corrects it from the evidence, in the spirit of
conformal prediction (Vovk, Gammerman and Shafer 2005): the probability a model
announces is treated as a score, not as a truth, and what matters is where that
score ranks among past ones.

Each judgment becomes `s = −ln p`. The scores of all hosts go into one tail
model of their own, and the calibrated probability of a new judgment is the
probability, under that model, that a normal score exceeds it. How often a
score enters the tail at all is a rank among exchangeable scores, exact
whatever the quality of the underlying model. Inside the tail the scores are
taken as exponential, which is exact whenever the model's error has the form
`p_model ≈ c · p_true^a`: a model that is off by a constant factor, by a power,
or both, is brought back to the announced frequency. If the model were exact,
`s` would be exponential with mean 1 and nothing would change.

Two points of detail. Most judgments concern ordinary values the model does
not grade (`p = 1`): they count in the frequencies without entering the tail.
And a judgment that produced an alert enters with the score of an ordinary
exceedance, as above: an attack must not move the yardstick that judged it.

## Behaviour of a host

For each local host and each analysis window (one minute), four quantities are
measured: bytes sent to the outside, flows opened, distinct hosts contacted,
and flows received. Each is a series treated alike.

**Level.** A value is first taken in logarithm and compared with what the host
is doing these days, its running median `m`, tracked by stochastic
approximation (Robbins and Monro 1951): `m` moves up one step when the value is
above and down one step when it is below, and settles where both happen equally
often. What is analysed is the deviation `ln v − m`. A host that follows the
rhythm of the day is not in excess every afternoon, and hosts of very different
sizes become comparable. Counts are integers: a uniform draw spreads them over
`[v, v+1)` so that thresholds do not stick on a step.

**Excursions.** Judging each window alone would be wrong twice. Neighbouring
windows resemble each other, which breaks the independence extreme-value theory
relies on; and a ten-minute upload is not ten one-minute uploads but one fact,
whose length is precisely what distinguishes it. The series is therefore cut
into excursions: runs of windows whose deviation exceeds its own 95th
percentile over the last day or two (the group's, until the host has two hours
of activity), closed by two windows below (runs declustering, Smith and
Weissman 1994). An excursion is measured against the threshold in force when
it began.
That is what makes a slow upload visible: its rate is unremarkable, but it stays
above the threshold for hours where the host's usual bursts last minutes.

**Marks.** An excursion carries two marks: the logarithm of its total volume
and the logarithm of its duration. Each has its own tail model per host, with
the scale shared across hosts, and its own calibrator shared by the network.
The excursion is judged as it grows, on the more surprising of the two marks,
each at half the threshold. Since both marks only grow, judging at every window
is the same as judging once on the final value: the number of tests is the
number of excursions, not of windows.

**Young hosts.** A host is judged on its own history after two days: one for
its level and threshold to see a whole daily cycle, one for its excursions to
be measured against them. Until then it is judged against the group, with a
probability multiplied by 100: differing from one's neighbours is weaker
evidence than differing from oneself.

**Habituation.** An excursion judged abnormal teaches the level and the
threshold one window in ten, and enters the mark models once, with the size of
an ordinary exceedance. The nightly backup alerts on the first nights, then
becomes a habit; a change of regime is accepted within hours.

## Scans

A healthy host talks to services that exist: its first connection to a given
address and port almost always succeeds. A scanner does not know where the
services are and almost always fails. This is the threshold random walk of
Jung, Paxson, Berger and Balakrishnan (2004), with the reflecting barrier of
Schechter, Jung and Berger (2004).

Each first contact of a host (an address and port it has not tried before) is
a Bernoulli trial, succeeding with probability `θ₀ = 0.8` for a normal host and
`θ₁ = 0.2` for a scanner. The log-likelihood ratio is accumulated and never
goes below zero:

```math
s \leftarrow \max\!\left(0,\; s + \begin{cases}\ln\frac{1-\theta_1}{1-\theta_0} = +\ln 4 & \text{failure}\\[4pt] \ln\frac{\theta_1}{\theta_0} = -\ln 4 & \text{success}\end{cases}\right)
```

This is Page's CUSUM (1954), optimal for detecting a change as early as
possible (Lorden 1971, Moustakides 1986). Under normal behaviour the mean
number of trials before a false alarm is at least `e^h` for an alarm threshold
`h`. That bound adds up over hosts: with `N` first contacts a day on the whole
network, at most `N·e^{-h}` false alarms a day are expected. Hence

```math
h = \ln\frac{N}{b}
```

With the defaults and a small network this is 9.9 nats: eight more failures
than successes. Retries to a door already tried do not count, so a client
insisting on a dead server is not a scanner.

A failed attempt is a TCP flow that carries a SYN and no ACK: the client never
received an answer to acknowledge. When the exporter gives no flags, it is a
flow of at most three packets carrying no payload, from a client port.

## Beacons

An implant waiting for orders calls its server at a fixed interval, give or
take some jitter; a person does not. For each channel (local host, outside
server, port, protocol), the times of the last contacts are kept, connections
within two seconds being one contact. There are two ways of being regular, and
one test for each.

**A timer** that sleeps `T` seconds after each call produces nearly equal gaps,
but its phase drifts and after a few dozen cycles the spectrum shows no clean
line. The concentration test looks at the gaps themselves. Under the null
hypothesis arrivals are memoryless (a Poisson process) and gaps are
exponential: widely spread, never clustered around their median. The gaps are
split into two interleaved halves. The first only fixes a centre, its median.
In the second, independent of the first, the gaps within ±25 % of that centre
are counted. Whatever the centre, an exponential gap falls in such a band with
probability at most

```math
\max_c \left(e^{-c(1-w)} - e^{-c(1+w)}\right) \approx 0.19 \quad\text{for } w = 0.25
```

so the count is dominated by a binomial, whose tail gives a probability with no
asymptotics. A beacon puts nearly all its gaps in the band; up to a quarter of
missed or stray contacts does not change the verdict.

**A scheduled task** ("every five minutes" on the clock) keeps its phase
indefinitely, even when calls are missing or other connections fall in between.
The gaps are then blurred, but the spectrum keeps a line. Contacts are counted
in 512 bins and Fisher's exact test (1929) is applied to the periodogram: `g`
is the share of the strongest ordinate in the total power, and under white
noise `P(g > x) ≤ m(1 − x)^{m−1}` for `m` ordinates. A line is kept only if it
matches the rhythm of the contacts, three per cycle at most: a machine used by
day and not by night shows a 24-hour line made of dozens of contacts per cycle,
which is its owner's rhythm and not a timer's.

The smaller of the two probabilities is doubled (two tests), and compared with
the beacon share of the budget divided by ten times the number of channels, as
each channel is examined several times in its life.

Regular is not hostile: clock synchronisation, monitoring probes and connected
devices polling their cloud are regular too. The detector says what is periodic
and with whom, lowers the severity of a service many local hosts share, reports
a channel when it is discovered and then once a week, and leaves it to ignore
rules to put away what you recognise.

## Traffic mix

Some attacks are invisible host by host: a thousand sources sending three
packets each. For each window, the flows are distributed along four axes
(source address, destination address, source port, destination port) and the
dispersion of each distribution is measured by its Shannon entropy (Lakhina,
Crovella and Diot 2005), with the Miller–Madow correction for small samples and
normalised by its maximum:

```math
H = -\sum_i p_i \ln p_i + \frac{K-1}{2N}, \qquad \tilde H = \frac{H}{\ln K}
```

for `N` flows over `K` distinct values. Normalised entropy depends little on
volume, which makes a quiet night and a busy hour comparable. Attacks move
these four numbers in ways that sign them: a scan spreads destinations and
concentrates sources, a flood does the opposite.

Each entropy is followed by two tail models, one for rises and one for falls
(the same series with its sign changed). The eight tests of a window share the
threshold. A window of fewer than 50 flows is not judged.

## Exporter silence

An exporter that goes quiet makes NTWatcher blind, and an eye that sees
nothing should say so. Each exporter has its own rhythm: softflowd sends
bursts every so often, a busy router sends continuously. The gaps between
datagrams of each exporter, in logarithm, feed a tail model, and the current
silence is judged against it once it exceeds `silence_after` (three minutes).
Three minutes without a datagram is ordinary for one exporter and unthinkable
for another. The time during which NTWatcher itself was stopped is nobody's
silence and is not counted.

## Risk score

Each alert adds its surprise to the score of its subject, capped at 64 bits per
alert, and the score halves every six hours:

```math
R(t) = \sum_{\text{alerts } i} \min(\text{bits}_i, 64)\; 2^{-(t-t_i)/6\,\text{h}}
```

Surprises are logarithms of probabilities, so adding them is multiplying the
probabilities: the score is the improbability of everything a host did lately,
taken as independent facts.

## Counting in bounded memory

- **Distinct values** (hosts contacted, ports probed): exact up to 48, then
  HyperLogLog with 1024 registers (Flajolet, Fusy, Gandouet and Meunier 2007),
  a standard error of 3.3 %.
- **Heaviest keys** (where an upload went, where a flood came from): the
  Misra–Gries summary (1982) with eight counters. Any key weighing more than a
  ninth of the total is found, and its reported weight is a lower bound: hence
  "at least 94 % of it went to" in alerts.
- **Hashes** take the `seed` of the configuration. It is fixed by default, so
  that a replay reproduces the same alerts; give it a value of your own if you
  want addresses that collide to be impossible to choose in advance.

## What has been checked

The statistical claims above are tested, not only stated
([`internal/mathx/mathx_test.go`](../internal/mathx/mathx_test.go)):

| Claim | Test |
|---|---|
| On an exponential tail, a "one in a thousand" value arrives once in a thousand, with 32 values kept out of 2000 as with 8 out of 60 | `TestTailExactOnExponential` |
| The same holds for the logarithm of a Pareto variable of index 1.3 | `TestTailExactOnLogPareto` |
| On a Gaussian tail the model stays on the cautious side of the announced frequency | `TestTailConservativeOnGaussian` |
| Calibration brings a cautious model (5.95·10⁻⁴ observed for 10⁻³ announced) back to 9.91·10⁻⁴, and an over-confident one (3.65·10⁻³) down to 1.44·10⁻³; the second correction is approximate, its scores having no exponential tail | `TestCalibratorRestoresFrequency` |
| The walk's mean run length under normal behaviour is at least `e^h` | `TestWalkFalseAlarmBound` |
| Poisson arrivals are rejected at the 1 % level about 1 % of the time, no more; a 60-second beacon with 20 % jitter and one call in five missing is seen below 10⁻⁶ | `TestConcentrationTest` |
| A sinusoid buried in noise three times its size is found, at the right frequency, below 10⁻⁶ | `TestFisherG` |
| With a shared scale, a series of forty observations prices a six-in-a-million value within a factor of 30, nine times in ten, and stays within one and a half times the announced false-alarm frequency | `TestTailBorrowsStrengthFromPool` |

The detectors as a whole are measured by a study that replays nine attacks on
random simulated networks and counts what is seen, how fast, and how many
alerts a network without attack produces:

```sh
NTW_STUDY=12 go test ./internal/detect -run TestPowerStudy -v
NTW_STUDY=8 NTW_STUDY_DAYS=10 go test ./internal/detect -run TestPowerStudy -v
```

Its figures are in the [README](../README.md#what-was-measured).

## Approximations and limits

- **The budget is a target, not a guarantee.** It bounds false alarms when
  traffic keeps the statistics it had. Something a host does for the first time
  is news even when it is harmless. On simulated quiet networks the realised
  rate was 0.4 to 0.6 alerts a day for 25 hosts and 1.3 for 200, for a budget
  of 1.
- **Bonferroni over dependent tests** is conservative: the four bounded
  detectors spend less than their share.
- **Exchangeability** is what every tail model assumes, and trends break it.
  The running median and the limited memory absorb the daily cycle; a weekly
  one (a quiet weekend, a Monday backup) is learned by habituation, after
  alerting once or twice, not modelled.
- **Calibration is pooled.** It makes the alert frequency right over the
  network, not for each host separately.
- **The scan model's two probabilities** (0.8 and 0.2) describe typical clients
  and scanners. A host that legitimately fails most of its first contacts, a
  peer-to-peer client for instance, will be reported and belongs in an ignore
  rule.
- **Poisson arrivals** are the null hypothesis of the beacon tests. Human
  traffic is burstier than Poisson, which spreads gaps further and keeps the
  concentration test on the safe side; it remains a model.
- **Sampled export** removes the evidence the scan detector needs: sampled
  flows are left out of it.
- **Flows only.** No payload, no names: two different activities with the same
  volumes and timings are the same to NTWatcher.

## References

- S. Axelsson, "The base-rate fallacy and the difficulty of intrusion
  detection", *ACM Transactions on Information and System Security* 3(3), 2000.
- A. A. Balkema and L. de Haan, "Residual life time at great age", *Annals of
  Probability* 2(5), 1974.
- R. A. Fisher, "Tests of significance in harmonic analysis", *Proceedings of
  the Royal Society A* 125, 1929.
- P. Flajolet, É. Fusy, O. Gandouet and F. Meunier, "HyperLogLog: the analysis
  of a near-optimal cardinality estimation algorithm", *Analysis of Algorithms*,
  2007.
- B. M. Hill, "A simple general approach to inference about the tail of a
  distribution", *Annals of Statistics* 3(5), 1975.
- J. Jung, V. Paxson, A. W. Berger and H. Balakrishnan, "Fast portscan
  detection using sequential hypothesis testing", *IEEE Symposium on Security
  and Privacy*, 2004.
- A. Lakhina, M. Crovella and C. Diot, "Mining anomalies using traffic feature
  distributions", *ACM SIGCOMM*, 2005.
- G. Lorden, "Procedures for reacting to a change in distribution", *Annals of
  Mathematical Statistics* 42(6), 1971.
- G. A. Miller, "Note on the bias of information estimates", in *Information
  Theory in Psychology*, 1955.
- J. Misra and D. Gries, "Finding repeated elements", *Science of Computer
  Programming* 2(2), 1982.
- G. V. Moustakides, "Optimal stopping times for detecting changes in
  distributions", *Annals of Statistics* 14(4), 1986.
- E. S. Page, "Continuous inspection schemes", *Biometrika* 41, 1954.
- J. Pickands, "Statistical inference using extreme order statistics", *Annals
  of Statistics* 3(1), 1975.
- H. Robbins and S. Monro, "A stochastic approximation method", *Annals of
  Mathematical Statistics* 22(3), 1951.
- S. E. Schechter, J. Jung and A. W. Berger, "Fast detection of scanning worm
  infections", *Recent Advances in Intrusion Detection*, 2004.
- R. L. Smith and I. Weissman, "Estimating the extremal index", *Journal of the
  Royal Statistical Society B* 56(3), 1994.
- V. Vovk, A. Gammerman and G. Shafer, *Algorithmic Learning in a Random
  World*, Springer, 2005.
- RFC 3954 (NetFlow version 9), RFC 7011 and RFC 7012 (IPFIX), RFC 5424
  (syslog).
