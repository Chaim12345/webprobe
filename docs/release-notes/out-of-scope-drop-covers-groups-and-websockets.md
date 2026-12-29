# "Drop all out-of-scope requests" covers send groups and WebSockets

With this setting on, Repeater's send group modes, WebSocket connections (Repeater, extensions, the agent and the scanner's hijacking check) and the API client's event streams are now refused for a target outside the scope, before anything connects. They were sent before. Each refused request is named in the event log.
