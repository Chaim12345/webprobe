//! The schemas are written for these tests. The expected documents are
//! written out by hand, following the GraphQL specification's rules for
//! aliases (section 2.7), variables (2.10) and fragments (2.8).

use serde_json::json;

use super::*;

const SHOP: &str = r#"
type Query {
  me: User
  product(id: ID!): Product
  search(text: String!, first: Int, filter: Filter, tags: [String!]): [Result!]!
}
type Mutation {
  login(user: String!, password: String!, remember: Boolean): Session
  ping(n: Int!): Int
}
type Subscription { ticks(every: Int!): Int }
input Filter { max: Int, brand: String }
enum Role { ADMIN USER }
type User { id: ID! name: String role: Role posts: [Post!]! friends: [User!]! }
type Post { id: ID! title: String author: User! comments: [Comment!]! }
type Comment { id: ID! text: String post: Post! by: User }
type Product { id: ID! name: String }
type Session { token: String user: User }
union Result = Product | Post
"#;

fn shop() -> Schema {
    Schema::from_sdl(SHOP.as_bytes()).unwrap()
}

fn lines(values: &[&str]) -> Vec<String> {
    values.iter().map(|v| (*v).to_string()).collect()
}

#[test]
fn one_operation_is_written_once_for_each_value_under_an_alias() {
    let batch = shop()
        .alias_batch(
            OperationKind::Mutation,
            "login",
            1,
            "password",
            &lines(&["123456", "letmein", "pass\"word"]),
            DEFAULT_ALIASES,
        )
        .unwrap();
    assert_eq!((batch.aliases, batch.left_out), (3, 0));
    assert_eq!(batch.built.name, "login_batch");
    assert_eq!(batch.built.kind, OperationKind::Mutation);
    assert_eq!(
        batch.built.query,
        "mutation login_batch($user: String!, $remember: Boolean, $password_1: String!, $password_2: String!, $password_3: String!) {
  login_1: login(user: $user, password: $password_1, remember: $remember) { ...loginFields }
  login_2: login(user: $user, password: $password_2, remember: $remember) { ...loginFields }
  login_3: login(user: $user, password: $password_3, remember: $remember) { ...loginFields }
}

fragment loginFields on Session {
  token
}"
    );
    // The values travel as variables, so a quote in one is only a character.
    assert_eq!(
        batch.built.variables,
        json!({
            "user": "string",
            "remember": false,
            "password_1": "123456",
            "password_2": "letmein",
            "password_3": "pass\"word",
        })
    );
}

#[test]
fn a_batch_holds_no_more_than_the_limit_the_user_set() {
    let schema = shop();
    let many: Vec<String> = (0..2500).map(|n| n.to_string()).collect();
    let batch = |limit| {
        schema
            .alias_batch(OperationKind::Mutation, "ping", 3, "n", &many, limit)
            .unwrap()
    };
    let small = batch(DEFAULT_ALIASES);
    assert_eq!((small.aliases, small.left_out), (10, 2490));
    assert_eq!(small.built.query.matches(": ping(").count(), 10);
    // A scalar is returned: there is no selection set and no fragment.
    assert!(
        !small.built.query.contains("fragment"),
        "{}",
        small.built.query
    );
    assert_eq!(small.built.variables["n_10"], json!(9));
    // Whatever is asked for, a batch stops at the most there is.
    let most = batch(usize::MAX);
    assert_eq!((most.aliases, most.left_out), (MAX_ALIASES, 1500));
    assert_eq!(batch(0).aliases, 1);
}

#[test]
fn a_value_is_read_as_the_arguments_type_says() {
    let schema = shop();
    let search = |vary: &str, value: &str| {
        schema
            .alias_batch(OperationKind::Query, "search", 2, vary, &lines(&[value]), 5)
            .map(|b| b.built.variables[format!("{vary}_1")].clone())
    };
    assert_eq!(search("text", "7").unwrap(), json!("7"));
    assert_eq!(search("first", "7").unwrap(), json!(7));
    assert_eq!(
        search("filter", r#"{"max": 3}"#).unwrap(),
        json!({"max": 3})
    );
    assert_eq!(search("tags", r#"["a","b"]"#).unwrap(), json!(["a", "b"]));
    for (vary, value) in [
        ("first", "seven"),
        ("first", "1.5"),
        ("filter", "3"),
        ("tags", "a"),
    ] {
        let refused = search(vary, value).unwrap_err();
        assert!(
            matches!(refused, GraphqlError::BatchValue { .. }),
            "{vary} {value}: {refused}"
        );
    }
    // The union it returns is selected once, in the fragment.
    let batch = schema
        .alias_batch(
            OperationKind::Query,
            "search",
            2,
            "text",
            &lines(&["a", "b"]),
            5,
        )
        .unwrap();
    assert_eq!(batch.built.query.matches("... on Product").count(), 1);
    assert!(
        batch
            .built
            .query
            .contains("\n\nfragment searchFields on Result {")
    );
}

#[test]
fn what_cannot_be_batched_is_refused_with_the_reason() {
    let schema = shop();
    let batch = |kind, name: &str, vary: &str, values: &[&str]| {
        schema
            .alias_batch(kind, name, 2, vary, &lines(values), 5)
            .unwrap_err()
    };
    assert!(matches!(
        batch(OperationKind::Mutation, "nope", "x", &["1"]),
        GraphqlError::NoOperation(_)
    ));
    assert!(matches!(
        batch(OperationKind::Mutation, "login", "pin", &["1"]),
        GraphqlError::NoArgument { .. }
    ));
    assert!(matches!(
        batch(OperationKind::Mutation, "login", "password", &[]),
        GraphqlError::BatchEmpty
    ));
    assert!(matches!(
        batch(OperationKind::Subscription, "ticks", "every", &["1"]),
        GraphqlError::BatchSubscription
    ));
}

fn written(cycles: &Cycles) -> Vec<String> {
    cycles.found.iter().map(ToString::to_string).collect()
}

#[test]
fn the_cycles_of_a_schema_are_each_listed_once_shortest_first() {
    let cycles = shop().cycles();
    assert!(!cycles.more);
    assert_eq!(
        written(&cycles),
        [
            "User.friends > User",
            "Comment.post > Post.comments > Comment",
            "Post.author > User.posts > Post",
            "Comment.by > User.posts > Post.comments > Comment",
        ]
    );
}

#[test]
fn a_schema_without_a_cycle_has_none_and_a_union_leads_to_its_members() {
    let flat = Schema::from_sdl(b"type Query { a: A } type A { b: B } type B { n: Int }").unwrap();
    assert_eq!(flat.cycles(), Cycles::default());
    let through_union = Schema::from_sdl(
        b"type Query { n: Node } union Node = Folder | File \
          type Folder { children: [Node!]! } type File { name: String }",
    )
    .unwrap();
    assert_eq!(
        written(&through_union.cycles()),
        ["Folder.children > Node.... on > Folder"]
    );
}

#[test]
fn the_search_stops_at_its_limits_on_a_schema_where_everything_meets() {
    // 60 types, each with a field to every other: far more cycles than fit.
    let names: Vec<String> = (0..60).map(|n| format!("T{n:02}")).collect();
    let mut sdl = String::from("type Query { t: T00 }\n");
    for name in &names {
        let fields: Vec<String> = names.iter().map(|to| format!("to{to}: {to}")).collect();
        sdl.push_str(&format!("type {name} {{ {} }}\n", fields.join(" ")));
    }
    let started = std::time::Instant::now();
    let cycles = Schema::from_sdl(sdl.as_bytes()).unwrap().cycles();
    assert!(cycles.more);
    assert_eq!(cycles.found.len(), MAX_CYCLES);
    assert!(cycles.found.iter().all(|c| c.0.len() <= MAX_CYCLE_LEN));
    // The shortest are kept: each of the 60 types' field to itself comes
    // first, then cycles of two.
    for (n, cycle) in cycles.found.iter().take(60).enumerate() {
        assert_eq!(cycle.to_string(), format!("T{n:02}.toT{n:02} > T{n:02}"));
    }
    assert!(cycles.found[60..].iter().all(|c| c.0.len() == 2));
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}

/// A large schema with one small cycle far from the root: found, and
/// quickly. 3,000 types in a chain, the last two naming each other.
#[test]
fn a_cycle_in_a_large_schema_is_found_without_walking_all_of_it() {
    let mut sdl = String::from("type Query { t: T0000 }\n");
    for n in 0..3000 {
        let next = if n == 2999 { 2998 } else { n + 1 };
        sdl.push_str(&format!(
            "type T{n:04} {{ next: T{next:04} name: String }}\n"
        ));
    }
    let schema = Schema::from_sdl(sdl.as_bytes()).unwrap();
    let started = std::time::Instant::now();
    let cycles = schema.cycles();
    assert_eq!(written(&cycles), ["T2998.next > T2999.next > T2998"]);
    assert!(!cycles.more);
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}
