# Intruder settings are saved with the project

The project file now keeps Intruder's payload type for each payload set (numbers, brute forcer, dates, null payloads and the rest, with their options), the attack settings (resource pool, retries, Grep - Match, Grep - Extract, Grep - Payloads, payload encoding), the extension payload processors and "Update Host header to match target".

Before, only the attack type, the request and simple-list payloads were saved: after reopening a project every set was a simple list and the settings were back to their defaults.

Projects saved by an earlier version open as before (simple lists, default settings).
