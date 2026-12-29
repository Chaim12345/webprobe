//! The GraphQL tools (NX-16): list a schema's operations and build the
//! requests. Catalog only (REST, MCP, CLI), like the API client's tools.

use serde_json::{Value, json};
use webprobe_support::util;

use crate::api_client;
use crate::graphql::{
    self, Built, DEFAULT_DEPTH, Endpoint, GraphqlError, OperationKind, SCHEMA_MAX_BYTES, Schema,
};
use crate::tasks::{self, TaskKind};

use super::model::{ToolCall, ToolSpec};
use super::suite::{ToolError, ToolReply};
use super::tools::{ToolCtx, ToolOutcome};

/// Requests one call returns in full; the rest are counted.
const BUILD_ROWS: usize = 50;

fn source_props() -> Value {
    json!({
        "history_id": {"type": "integer", "description": "a history row whose response is an introspection answer; its request gives the endpoint and headers"},
        "url": {"type": "string", "description": "the GraphQL endpoint: where the built requests go, and, without another source, where the introspection query is sent (it must be in the call's origins)"},
        "schema": {"type": "string", "description": "the schema itself: the introspection JSON, or a schema in the definition language (SDL)"},
        "path": {"type": "string", "description": "or a file holding it on the machine running WebProbe"},
    })
}

fn schema_of(mut properties: Value, extra: Value) -> Value {
    if let (Some(all), Value::Object(extra)) = (properties.as_object_mut(), extra) {
        all.extend(extra);
    }
    json!({"type": "object", "properties": properties, "required": []})
}

pub fn specs() -> Vec<ToolSpec> {
    vec![
        ToolSpec::new(
            "graphql_operations",
            "List the queries, mutations and subscriptions of a GraphQL schema with their arguments and return types, and the cycles among its types (User.posts > Post.author > User), which a query can follow as deep as the server lets it (graphql_build_request builds one with cycle), and points_of_interest: the types, fields and arguments whose names point at credentials, tokens, roles, personal data, files, addresses the server may call, debug switches or deletes, found by name only. The schema comes from history_id, schema or path, else from an introspection query sent to url. A schema is an introspection answer (JSON) or a file in the schema definition language (SDL, schema.graphql).",
            schema_of(source_props(), json!({})),
        ).sends(),
        ToolSpec::new(
            "graphql_build_request",
            "Build a request for one GraphQL operation, or for each of them, with placeholder variables of the right types and nested selection sets. With alias_batch, one request with one operation many times. With cycle, one query that follows a cycle of the schema's types round and round. A subscription also comes with the WebSocket messages that start it (graphql-transport-ws and the older graphql-ws) and, as websocket_send, the arguments that make the websocket_send tool open it and collect its events. Needs an endpoint (url, or the history row's). save: api_collection keeps them as a saved API collection, site_map adds them to the site map, scan queues an active scan of them (which sends them, mutations included; the url must be in the call's origins). Without scan no operation is sent.",
            schema_of(
                source_props(),
                json!({
                    "operation": {"type": "string", "description": "the operation's name (default: all of them)"},
                    "kind": {"type": "string", "enum": ["query", "mutation", "subscription"], "description": "only operations of this kind"},
                    "depth": {"type": "integer", "description": "levels of nested selection sets, 1 to 6 (default 3)"},
                    "connection_init": {"type": "object", "description": "for a subscription: the payload of the WebSocket's first message, where many servers take the token, such as {\"Authorization\": \"Bearer ...\"} (default: an empty object)"},
                    "save": {"type": "string", "enum": ["api_collection", "site_map", "scan"]},
                    "alias_batch": {
                        "type": "object",
                        "description": "build one request that holds the query or mutation named by operation many times under aliases, each with another value for one argument (a list of passwords against a login in one request). It is built and returned, never sent; it cannot be saved as a scan",
                        "properties": {
                            "argument": {"type": "string", "description": "the argument that takes the values"},
                            "values": {"type": "array", "items": {"type": "string"}, "description": "one value for each copy: text for String and ID, JSON for other types"},
                            "limit": {"type": "integer", "description": "the most copies (default 10, at most 1000); values beyond it are left out and counted"},
                        },
                        "required": ["argument", "values"],
                    },
                    "cycle": {
                        "type": "object",
                        "description": "build one query that follows a cycle among the schema's types, to see whether the server limits depth: its answer grows with every round. It is built and returned, never sent; it cannot be saved as a scan",
                        "properties": {
                            "index": {"type": "integer", "description": "the cycle's place in the cycles list of graphql_operations, from 0"},
                            "rounds": {"type": "integer", "description": "how often the query goes round (default 5); the nesting is 400 levels at most"},
                        },
                        "required": ["index"],
                    },
                }),
            ),
        ).sends(),
    ]
}

/// Handle one of [`specs`]' tools; `None` means another module owns the name.
pub fn execute(ctx: &mut ToolCtx<'_>, call: &ToolCall) -> Option<ToolOutcome> {
    let result = match call.name.as_str() {
        "graphql_operations" => operations(ctx, &call.args),
        "graphql_build_request" => build(ctx, &call.args),
        _ => return None,
    };
    Some(match result {
        Ok(content) => ToolOutcome::ok(content),
        Err(ToolError(why)) => ToolOutcome::err(why),
    })
}

fn failed(e: GraphqlError) -> ToolError {
    ToolError(e.to_string())
}

fn text<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

/// The schema the call names, and the endpoint when it gives one.
fn load(ctx: &ToolCtx<'_>, args: &Value) -> Result<(Schema, Option<Endpoint>), ToolError> {
    let named = text(args, "url")
        .map(Endpoint::from_url)
        .transpose()
        .map_err(failed)?;
    if let Some(id) = args.get("history_id").and_then(Value::as_u64) {
        let entry = ctx
            .shared
            .history
            .get(id)
            .ok_or_else(|| ToolError(format!("history id {id} does not exist")))?;
        let resp = entry
            .resp_raw
            .as_ref()
            .ok_or_else(|| ToolError(format!("history id {id} has no response")))?;
        let schema = Schema::from_response(resp).map_err(failed)?;
        let captured = Endpoint::from_request(&entry.req_raw, entry.https, &entry.host, entry.port);
        return Ok((schema, named.or(Some(captured))));
    }
    if let Some(document) = text(args, "schema") {
        return Ok((
            Schema::from_document(document.as_bytes()).map_err(failed)?,
            named,
        ));
    }
    if let Some(path) = text(args, "path") {
        let document = util::read_text_file_capped(std::path::Path::new(path), SCHEMA_MAX_BYTES)
            .map_err(|e| ToolError(format!("could not read {path}: {e}")))?;
        return Ok((
            Schema::from_document(document.as_bytes()).map_err(failed)?,
            named,
        ));
    }
    let endpoint = named.ok_or("give history_id, schema, path or url")?;
    let (_, response) =
        graphql::fetch_introspection(ctx.shared, ctx.scope, &endpoint).map_err(failed)?;
    Ok((
        Schema::from_response(&response).map_err(failed)?,
        Some(endpoint),
    ))
}

fn operations(ctx: &ToolCtx<'_>, args: &Value) -> ToolReply {
    let (schema, endpoint) = load(ctx, args)?;
    let rows: Vec<Value> = schema
        .operations()
        .iter()
        .map(|o| {
            json!({
                "kind": o.kind.keyword(),
                "name": o.name,
                "args": o.args.iter().map(|a| json!({"name": a.name, "type": a.type_text, "required": a.required})).collect::<Vec<_>>(),
                "returns": o.returns,
            })
        })
        .collect();
    let cycles = schema.cycles();
    let (interest, more_interest) = schema.points_of_interest();
    Ok(json!({
        "url": endpoint.map(|e| e.url()),
        "operations": rows,
        "cycles": cycles.found.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "more_cycles": cycles.more,
        "points_of_interest": interest
            .iter()
            .map(|p| json!({"kind": p.category, "place": p.place}))
            .collect::<Vec<_>>(),
        "more_points_of_interest": more_interest,
    })
    .to_string())
}

fn build(ctx: &ToolCtx<'_>, args: &Value) -> ToolReply {
    let kind = match text(args, "kind") {
        None => None,
        Some(word) => Some(OperationKind::parse(word).ok_or_else(|| {
            ToolError(format!(
                "unknown kind {word}: use query, mutation or subscription"
            ))
        })?),
    };
    let save = text(args, "save");
    if let Some(other) = save.filter(|s| !matches!(*s, "api_collection" | "site_map" | "scan")) {
        return Err(format!("unknown save {other}: use api_collection, site_map or scan").into());
    }
    let (schema, endpoint) = load(ctx, args)?;
    let endpoint = endpoint.ok_or("give url: where the requests go")?;
    let depth = args
        .get("depth")
        .and_then(Value::as_u64)
        .map_or(DEFAULT_DEPTH, |d| {
            usize::try_from(d).unwrap_or(DEFAULT_DEPTH)
        });
    let init = match args.get("connection_init") {
        None | Some(Value::Null) => json!({}),
        Some(payload) if payload.is_object() => payload.clone(),
        Some(_) => return Err(failed(GraphqlError::InitPayload)),
    };
    let wanted = text(args, "operation");
    let built: Vec<Built> = schema
        .operations()
        .iter()
        .filter(|o| wanted.is_none_or(|w| w == o.name) && kind.is_none_or(|k| k == o.kind))
        .map(|o| schema.build(o.kind, &o.name, depth))
        .collect::<Result<_, _>>()
        .map_err(failed)?;
    if built.is_empty() {
        return Err(failed(GraphqlError::NoOperation(
            wanted.unwrap_or("at all").to_string(),
        )));
    }
    // One operation many times in one request, in place of the request for
    // it. Built and returned: a batch is the tester's to send.
    let mut batch = None;
    let built = match args.get("alias_batch").filter(|b| !b.is_null()) {
        None => built,
        Some(asked) => {
            if save == Some("scan") {
                return Err("an alias batch is not scanned: it is returned for you to send".into());
            }
            let operation = wanted.ok_or("alias_batch needs operation: the one to repeat")?;
            let kind = built
                .iter()
                .map(|b| b.kind)
                .find(|k| *k != OperationKind::Subscription)
                .unwrap_or(OperationKind::Subscription);
            let argument = text(asked, "argument").ok_or("alias_batch needs argument")?;
            let values: Vec<String> = asked
                .get("values")
                .and_then(Value::as_array)
                .ok_or("alias_batch needs values: an array of strings")?
                .iter()
                .map(|v| v.as_str().map(str::to_string))
                .collect::<Option<_>>()
                .ok_or("alias_batch: each value is a string (JSON text for a type that is not String or ID)")?;
            let limit = asked
                .get("limit")
                .and_then(Value::as_u64)
                .map_or(graphql::attacks::DEFAULT_ALIASES, |n| {
                    usize::try_from(n).unwrap_or(usize::MAX)
                });
            let made = schema
                .alias_batch(kind, operation, depth, argument, &values, limit)
                .map_err(failed)?;
            batch = Some(json!({"aliases": made.aliases, "values_left_out": made.left_out}));
            vec![made.built]
        }
    };
    // A query that follows a cycle, in place of the operations. Built and
    // returned, as the batch is.
    let mut followed = None;
    let built = match args.get("cycle").filter(|c| !c.is_null()) {
        None => built,
        Some(asked) => {
            if save == Some("scan") {
                return Err("a cycle query is not scanned: it is returned for you to send".into());
            }
            if batch.is_some() {
                return Err("give alias_batch or cycle, not both".into());
            }
            let index = asked
                .get("index")
                .and_then(Value::as_u64)
                .and_then(|n| usize::try_from(n).ok())
                .ok_or(
                    "cycle needs index: its place in the cycles of graphql_operations, from 0",
                )?;
            let rounds = asked
                .get("rounds")
                .and_then(Value::as_u64)
                .map_or(graphql::attacks::DEFAULT_ROUNDS, |n| {
                    usize::try_from(n).unwrap_or(usize::MAX)
                });
            let cycles = schema.cycles();
            let cycle = cycles.found.get(index).ok_or_else(|| {
                ToolError(format!(
                    "there is no cycle {index}: graphql_operations lists {}",
                    cycles.found.len()
                ))
            })?;
            let made = schema.cycle_query(cycle, rounds).map_err(failed)?;
            followed = Some(json!({"follows": cycle.to_string()}));
            vec![made]
        }
    };
    let requests: Vec<Value> = built
        .iter()
        .take(BUILD_ROWS)
        .map(|b| {
            let mut row = json!({
                "kind": b.kind.keyword(),
                "name": b.name,
                "query": b.query,
                "variables": b.variables,
                "request": String::from_utf8_lossy(&endpoint.request(b)),
            });
            if b.kind == OperationKind::Subscription {
                row["websocket"] = graphql::WsProtocol::ALL
                    .into_iter()
                    .map(|p| {
                        // Ready to pass to websocket_send, which opens
                        // the connection, sends both and collects events.
                        json!({
                            "subprotocol": p.subprotocol(),
                            "messages": b.websocket_messages_with(p, &init),
                            "websocket_send": {
                                "https": endpoint.https,
                                "host": endpoint.host,
                                "port": endpoint.port,
                                "path": endpoint.target,
                                "headers": {"Sec-WebSocket-Protocol": p.subprotocol()},
                                "messages": b.websocket_messages_with(p, &init),
                                "wait_ms": 5000,
                            },
                        })
                    })
                    .collect();
            }
            row
        })
        .collect();
    let mut out = json!({
        "url": endpoint.url(),
        "built": built.len(),
        "truncated": built.len() > BUILD_ROWS,
        "requests": requests,
    });
    if let Some(batch) = batch {
        out["alias_batch"] = batch;
    }
    if let Some(followed) = followed {
        out["cycle"] = followed;
    }
    match save {
        Some("api_collection") => {
            let collection = graphql::collection(&endpoint, &built);
            let id = api_client::update(ctx.shared, |section| {
                Ok::<_, ToolError>(api_client::add_collection(section, collection))
            })?;
            out["collection"] = id.into();
        }
        Some("scan") => {
            let url = endpoint.url();
            if !ctx.scope.in_scope_or_unscoped(&url) {
                return Err(failed(GraphqlError::OutOfScope(url)));
            }
            let entries = built
                .iter()
                .map(|b| endpoint.entry(endpoint.request(b)))
                .collect();
            out["task_id"] =
                tasks::enqueue(ctx.shared, "GraphQL operations", TaskKind::Audit(entries)).into();
        }
        Some(_) => {
            out["added_to_site_map"] =
                graphql::add_to_site_map(ctx.shared, &endpoint, &built).into();
        }
        None => {}
    }
    Ok(out.to_string())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::graphql::fixture_tests::{fixture, introspection_server};
    use crate::net::Shared;

    fn call(shared: &Arc<Shared>, origins: &[String], name: &str, args: Value) -> (bool, Value) {
        let out = super::super::catalog::call(shared, 1, "test", "goal", origins, name, args);
        let content = out["content"].as_str().unwrap_or_default().to_string();
        (
            out["ok"] == true,
            serde_json::from_str(&content).unwrap_or(Value::String(content)),
        )
    }

    #[test]
    fn a_fetched_schema_is_listed_only_for_a_url_in_scope() {
        let shared = Shared::in_memory();
        let url = format!("http://127.0.0.1:{}/graphql", introspection_server());
        let (ok, why) = call(
            &shared,
            &["http://other.test/".to_string()],
            "graphql_operations",
            json!({"url": url}),
        );
        assert!(
            !ok && why.as_str().is_some_and(|w| w.contains("out of scope")),
            "{why}"
        );
        let (ok, listed) = call(
            &shared,
            std::slice::from_ref(&url),
            "graphql_operations",
            json!({"url": url}),
        );
        assert!(ok, "{listed}");
        assert_eq!(listed["operations"][1]["name"], "user");
        assert_eq!(listed["operations"][1]["args"][0]["type"], "ID!");
    }

    #[test]
    fn built_requests_are_returned_and_saved() {
        let shared = Shared::in_memory();
        let args = |save: &str| json!({"schema": fixture().to_string(), "url": "http://api.test/graphql", "save": save});
        let (ok, built) = call(
            &shared,
            &[],
            "graphql_build_request",
            args("api_collection"),
        );
        assert!(ok, "{built}");
        assert_eq!(built["built"], 5);
        assert!(
            built["requests"][0]["request"]
                .as_str()
                .is_some_and(|r| r.starts_with("POST /graphql HTTP/1.1\r\n"))
        );
        assert_eq!(api_client::current(&shared).collections.len(), 1);
        let (ok, added) = call(&shared, &[], "graphql_build_request", args("site_map"));
        assert!(ok, "{added}");
        assert_eq!(added["added_to_site_map"], 5);
        let (_, again) = call(&shared, &[], "graphql_build_request", args("site_map"));
        assert_eq!(again["added_to_site_map"], 0);
        let (ok, unknown) = call(
            &shared,
            &[],
            "graphql_build_request",
            json!({"schema": fixture().to_string(), "url": "http://api.test/", "operation": "nope"}),
        );
        assert!(!ok, "{unknown}");
        // A scan sends the operations, so it needs the url in the origins.
        let (ok, refused) = call(&shared, &[], "graphql_build_request", args("scan"));
        assert!(
            !ok && refused.as_str().is_some_and(|w| w.contains("out of scope")),
            "{refused}"
        );
    }

    /// #1752: an alias batch is built and returned, with the count the
    /// caller set, and is never queued for a scan.
    #[test]
    fn an_alias_batch_is_built_within_its_limit_and_not_sent() {
        let shared = Shared::in_memory();
        let schema = "type Query { v: String } type Mutation { login(user: String!, password: String!): Session } type Session { token: String }";
        let ask = |batch: Value, save: Option<&str>| {
            let mut args = json!({
                "schema": schema,
                "url": "http://api.test/graphql",
                "operation": "login",
                "alias_batch": batch,
            });
            if let Some(save) = save {
                args["save"] = save.into();
            }
            call(&shared, &[], "graphql_build_request", args)
        };
        let values: Vec<String> = (0..25).map(|n| format!("pw{n}")).collect();
        let (ok, built) = ask(json!({"argument": "password", "values": values}), None);
        assert!(ok, "{built}");
        assert_eq!(built["built"], 1);
        assert_eq!(
            built["alias_batch"],
            json!({"aliases": 10, "values_left_out": 15})
        );
        let row = &built["requests"][0];
        assert_eq!(row["name"], "login_batch");
        assert_eq!(row["variables"]["password_10"], "pw9");
        let request = row["request"].as_str().unwrap();
        assert!(
            request.starts_with("POST /graphql HTTP/1.1\r\n"),
            "{request}"
        );
        assert_eq!(
            request
                .matches("login(user: $user, password: $password_")
                .count(),
            10
        );
        assert!(
            request.contains(r#""operationName":"login_batch""#),
            "{request}"
        );
        let (ok, more) = ask(
            json!({"argument": "password", "values": values, "limit": 25}),
            None,
        );
        assert!(ok && more["alias_batch"]["aliases"] == 25, "{more}");
        // Nothing was sent and nothing queued.
        assert!(shared.history.snapshot().is_empty());
        let (ok, refused) = ask(
            json!({"argument": "password", "values": ["a"]}),
            Some("scan"),
        );
        assert!(
            !ok && refused.to_string().contains("not scanned"),
            "{refused}"
        );
        let (ok, refused) = ask(json!({"argument": "pin", "values": ["a"]}), None);
        assert!(
            !ok && refused.to_string().contains("no argument pin"),
            "{refused}"
        );
    }

    #[test]
    fn the_operations_list_names_the_cycles_of_the_schema() {
        let shared = Shared::in_memory();
        let (ok, listed) = call(
            &shared,
            &[],
            "graphql_operations",
            json!({"schema": "type Query { me: User } type User { posts: [Post] } type Post { author: User }"}),
        );
        assert!(ok, "{listed}");
        assert_eq!(listed["cycles"], json!(["Post.author > User.posts > Post"]));
        assert_eq!(listed["more_cycles"], false);
        assert_eq!(listed["points_of_interest"], json!([]));
    }

    /// #1752 (InQL): the names worth a look are listed, and a query that
    /// follows a cycle is built and returned, not sent and not scanned.
    #[test]
    fn a_cycle_query_is_built_and_names_worth_a_look_are_listed() {
        let shared = Shared::in_memory();
        let schema = "type Query { me: User } type Mutation { deleteUser(id: ID!): Boolean } type User { apiKey: String posts: [Post] } type Post { author: User }";
        let (ok, listed) = call(
            &shared,
            &[],
            "graphql_operations",
            json!({"schema": schema}),
        );
        assert!(ok, "{listed}");
        assert_eq!(
            listed["points_of_interest"],
            json!([
                {"kind": "Deletes and resets", "place": "Mutation.deleteUser"},
                {"kind": "Tokens and keys", "place": "User.apiKey"},
            ])
        );
        assert_eq!(listed["more_points_of_interest"], false);
        let ask = |extra: Value| {
            let mut args = json!({"schema": schema, "url": "https://api.test/graphql"});
            for (k, v) in extra.as_object().unwrap() {
                args[k] = v.clone();
            }
            call(&shared, &[], "graphql_build_request", args)
        };
        let (ok, built) = ask(json!({"cycle": {"index": 0, "rounds": 2}}));
        assert!(ok, "{built}");
        assert_eq!(built["built"], 1);
        assert_eq!(
            built["cycle"],
            json!({"follows": "Post.author > User.posts > Post"})
        );
        let query = built["requests"][0]["query"].as_str().unwrap();
        assert_eq!(
            query.split_whitespace().collect::<Vec<_>>().join(" "),
            "query User_cycle { me { posts { author { posts { author { __typename } } } } } }"
        );
        // Nothing was sent or queued.
        assert!(shared.history.is_empty());
        assert!(built.get("task_id").is_none());
        for (bad, why) in [
            (json!({"cycle": {"index": 3}}), "there is no cycle 3"),
            (json!({"cycle": {}}), "cycle needs index"),
            (
                json!({"cycle": {"index": 0}, "save": "scan"}),
                "not scanned",
            ),
        ] {
            let (ok, refused) = ask(bad);
            assert!(!ok && refused.to_string().contains(why), "{refused}");
        }
    }

    /// #1752: a subscription comes with arguments for `websocket_send`,
    /// which opens it: the protocol in the upgrade, then the two messages.
    #[test]
    fn a_subscription_comes_with_the_arguments_that_open_it() {
        let shared = Shared::in_memory();
        let (ok, built) = call(
            &shared,
            &[],
            "graphql_build_request",
            json!({
                "schema": "type Query { v: String } type Subscription { ticks(every: Int!): Int }",
                "url": "https://api.test:8443/graphql?tenant=1",
                "operation": "ticks",
            }),
        );
        assert!(ok, "{built}");
        let open = &built["requests"][0]["websocket"][0]["websocket_send"];
        assert_eq!(open["https"], true);
        assert_eq!(open["host"], "api.test");
        assert_eq!(open["port"], 8443);
        assert_eq!(open["path"], "/graphql?tenant=1");
        assert_eq!(
            open["headers"]["Sec-WebSocket-Protocol"],
            "graphql-transport-ws"
        );
        let messages = open["messages"].as_array().unwrap();
        assert_eq!(messages.len(), 2);
        assert!(messages[0].as_str().unwrap().contains("connection_init"));
        assert!(
            messages[1]
                .as_str()
                .unwrap()
                .contains(r#""type":"subscribe""#)
        );
        // Within what websocket_send takes.
        assert!(messages.len() <= crate::agent::tools::websocket::WS_MAX_MESSAGES);
        assert!(open["wait_ms"].as_u64().unwrap() <= 5000);
        let legacy = &built["requests"][0]["websocket"][1]["websocket_send"];
        assert_eq!(legacy["headers"]["Sec-WebSocket-Protocol"], "graphql-ws");
        // A payload for the first message is put into it, and only an
        // object is taken.
        let with = |payload: Value| {
            call(
                &shared,
                &[],
                "graphql_build_request",
                json!({
                    "schema": "type Query { v: String } type Subscription { ticks: Int }",
                    "url": "https://api.test/graphql",
                    "operation": "ticks",
                    "connection_init": payload,
                }),
            )
        };
        let (ok, built) = with(json!({"Authorization": "Bearer t0k"}));
        assert!(ok, "{built}");
        let first = built["requests"][0]["websocket"][0]["websocket_send"]["messages"][0]
            .as_str()
            .unwrap();
        let first: Value = serde_json::from_str(first).unwrap();
        assert_eq!(first["payload"]["Authorization"], "Bearer t0k");
        let (ok, refused) = with(json!("Bearer t0k"));
        assert!(!ok, "{refused}");
    }
}
