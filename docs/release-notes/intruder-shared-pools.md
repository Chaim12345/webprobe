# Intruder attacks can share a resource pool

An attack can run in one of the project's resource pools, or in the default
one, instead of a pool of its own: pick it under Intruder > Resource pool, or
make a new pool there. Attacks and scans in the same pool share its limit and
its delay, and a 429 or 503 answer slows all of them down. A change to the
pool counts at once, for running attacks too. A paused attack leaves its
places to the others.
