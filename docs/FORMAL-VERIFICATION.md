# Formal verification for WebProbe

This proposal introduces a **design-assurance workflow**, not a claim that the current Rust implementation has already been formally verified. Start with small, high-value models of concurrency and security boundaries; only expand when the model answers a concrete engineering question.

![WebProbe formal verification workflow](formal-verification-workflow.svg)

## Why this matters

Traditional tests execute selected examples. Property-based tests generate many inputs. A model checker explores all reachable states of a finite abstract model, including different interleavings of concurrent actions. That makes it useful for bugs that depend on a rare ordering: double claims, lost updates, budget overspend, cancellation races, stale ownership, and invalid state transitions.

The key limitation is equally important: **the checker proves properties of the model, not automatically of the Rust code**. The model can omit a behavior, encode the wrong assumption, or abstract away a relevant implementation detail. Treat the model as an explicit, reviewable contract and build a bridge to the implementation.

## The assurance ladder

| Technique | What it gives you | What it does not establish |
|---|---|---|
| Unit / integration tests | Evidence for selected executions | That untested executions are safe |
| Property-based testing | Broad input exploration and minimized counterexamples | Exhaustiveness over all inputs / schedules |
| Fuzzing | Finds crashes and unexpected behavior in actual code | Absence of bugs when a campaign finds none |
| Model checking (TLA+ / everystate) | Exhaustive exploration of a finite model; safety/liveness counterexamples | Correctness of the implementation unless the model is connected to it |
| Refinement / conformance | Evidence or proof that implementation behavior matches the abstract specification | Correctness beyond the assumptions and abstraction boundary |
| Theorem proving | Mathematical proof of stated obligations under explicit assumptions | That the specification captures the intended product requirements |
| Runtime monitoring | Detects violations in observed production executions | That unobserved executions are safe |

These techniques complement each other. They are not a single linear maturity score.

## What does a proof actually mean?

A proof is a chain of justified steps from assumptions to a conclusion. In software verification, first state the property precisely, then identify the system model and assumptions, and finally establish that the property follows.

For example, “a host is never claimed by two workers” is not precise enough until we define what a claim is, when it takes effect, what counts as a worker, and whether retries or leases can create a second owner.

### Safety and liveness

- **Safety:** something bad never happens. Example: a request budget is never exceeded; a cancelled task never becomes active again; a session cannot read another session's data.
- **Liveness:** something good eventually happens. Example: an eligible queued task eventually runs, assuming workers continue taking steps and dependencies eventually respond.
- **Invariant:** a state predicate that must hold in every reachable state. Example: `used_budget <= configured_budget`.
- **Temporal property:** a property about sequences of states over time. Liveness is typically temporal.
- **Precondition / assumption:** what the environment must guarantee for the claim to hold. A proof without explicit assumptions can be misleading.

A safety violation usually has a finite counterexample trace. A liveness violation may require reasoning about an infinite behavior and fairness assumptions.

## Model checking vs theorem proving

**Model checking** automatically explores a finite state space. TLA+ describes states and actions mathematically; a checker such as everystate explores the transitions and checks invariants and temporal properties. This is often the most practical first step for concurrent designs.

**Theorem proving** constructs a mathematical derivation. Tools such as TLAPS, Lean, Coq, Isabelle/HOL, and Why3 can establish deeper results, including unbounded claims, but require more explicit proof work and stronger modeling discipline.

**Bounded model checking** explores all behaviors up to a chosen bound. A pass only covers that bound. **Inductive proofs** can establish a property for all reachable states if the induction argument is valid. Do not call a bounded pass an unbounded proof.

## What everystate contributes

[everystate](https://github.com/mattzcarey/everystate) is a native, TLC-compatible TLA+ model checker. Its README documents safety and liveness checking, fairness, symmetry, random simulation, parallel search, PlusCal translation, and `everystate conform` for checking recorded executions against a specification.

Important limitations from its README:
- It keeps the explored state space in memory; very large state spaces can become impractical.
- Its random simulation samples behaviors and is not exhaustive.
- TLAPS proof checking is **not** provided; proof constructs are parsed and skipped.
- A passing model check validates the spec and configuration supplied, not the correctness of the production implementation.

## Candidate WebProbe models

These are proposed targets to validate against the actual implementation before writing a spec.

| Priority | Model | Example safety property | Example liveness question |
|---|---|---|---|
| 1 | Scheduler / host ownership | At most one active owner for a host lease | An eligible queued job is eventually scheduled |
| 2 | Request budget | Total dispatched requests never exceed the configured budget | Available budget is eventually consumed when work remains |
| 3 | Cancellation and retries | A terminally cancelled task is never dispatched again | A retryable task eventually reaches a terminal outcome |
| 4 | Authentication / session isolation | A principal cannot access another principal's task or result | An authorized request can complete when dependencies respond |
| 5 | Crawl lifecycle | A task cannot be both terminal and active | Every accepted task eventually completes or fails, under stated assumptions |

The names above are architectural areas to investigate, not assertions that WebProbe currently contains these exact defects or state machines.

## Suggested first experiment: exclusive host ownership

Model a small bounded set of workers and hosts. Represent the state explicitly, for example:
- `owner[host]`: no owner or the worker holding the claim;
- `phase[worker]`: idle, checked, claimed, released;
- a bounded work queue and retry state if they affect ownership.

State the invariant: each host has at most one active owner. Then model the actual check/claim/release steps. If checking availability and committing a claim are separate transitions, the checker may find an interleaving in which two workers both observe a free host before either commits. If the real implementation uses an atomic lock, lease, or compare-and-swap, model that mechanism rather than assuming it.

A counterexample is a useful design test: turn its action sequence into a deterministic Rust regression test. Do not “fix” the model merely to make it pass; make sure the changed model still represents the intended implementation.

## Closing the model-to-code gap

A pragmatic progression:

1. **Choose one promise.** Keep the first model small enough for reviewers to understand.
2. **Write the state machine.** Define state variables, initial state, allowed actions, and environment assumptions.
3. **Write properties before implementation changes.** Separate safety from liveness.
4. **Run everystate.** Keep the model and configuration in version control; retain counterexample traces.
5. **Map model actions to code.** Document which Rust functions / synchronization primitives implement each transition.
6. **Test the bridge.** Convert counterexamples into regression tests. Where practical, log state transitions and use `everystate conform -trace ...` to check real runs against the spec.
7. **Escalate selectively.** Use a Rust-oriented verifier or theorem prover only for critical properties that require stronger guarantees than finite-state model checking can provide.

A useful CI policy is to run fast, bounded model checks on every change to the relevant state machine, with a separate job for larger models. A green check should report the model version, configuration, state count, and properties checked—not simply say “formally verified.”

## References

- [everystate README and capabilities](https://github.com/mattzcarey/everystate)
- [everystate formal-verification agent skill](https://github.com/mattzcarey/everystate/tree/main/skills/formal-verification)
- [Learn TLA+: FAQ and introduction](https://learntla.com/intro/faq.html)
- [Apalache: symbolic model checking for TLA+](https://apalache-mc.org/)
- [RTEMS: formal verification approaches and refinement](https://docs.rtems.org/docs/6.3/eng/fv/approaches.html)
- [TLAPS paper: Verifying Safety Properties With the TLA+ Proof System](https://gallium.inria.fr/~doligez/publications/chaudhuri-et-al-ijcar-2010.pdf)

## Validation status

Documentation and diagram only. No Rust code, TLA+ model, or CI workflow is added by this change. The diagram is an explanatory architecture, not a representation of verified current internals. No local formatting, clippy, architecture-gate, or test commands were run in this environment.
