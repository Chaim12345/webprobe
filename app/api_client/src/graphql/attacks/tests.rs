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
  login(user: String!, code: String!, remember: Boolean): Session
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
            "code",
            &lines(&["first", "second", "qu\"ote"]),
            DEFAULT_ALIASES,
        )
        .unwrap();
    assert_eq!((batch.aliases, batch.left_out), (3, 0));
    assert_eq!(batch.built.name, "login_batch");
    assert_eq!(batch.built.kind, OperationKind::Mutation);
    assert_eq!(
        batch.built.query,
        "mutation login_batch($user: String!, $remember: Boolean, $code_1: String!, $code_2: String!, $code_3: String!) {
  login_1: login(user: $user, code: $code_1, remember: $remember) { ...loginFields }
  login_2: login(user: $user, code: $code_2, remember: $remember) { ...loginFields }
  login_3: login(user: $user, code: $code_3, remember: $remember) { ...loginFields }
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
            "code_1": "first",
            "code_2": "second",
            "code_3": "qu\"ote",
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
        batch(OperationKind::Mutation, "login", "code", &[]),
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
        ["Folder.children > Node ... on Folder"]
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

/// A wide schema, of the shape a generator such as PostGraphile makes: a
/// `Query` with two fields for each table, and each table with a field
/// back to `Query` and one relation. The search asks where a type's fields
/// lead at every step; with 2,000 tables that list has 4,000 entries.
#[test]
fn a_wide_schema_is_searched_without_building_its_lists_again_at_each_step() {
    let tables = 2000;
    let mut sdl = String::from("type Query {\n");
    for n in 0..tables {
        sdl.push_str(&format!("  one{n}: Table{n:04}\n  all{n}: [Table{n:04}]\n"));
    }
    sdl.push_str("}\n");
    for n in 0..tables {
        let next = (n + 1) % tables;
        sdl.push_str(&format!(
            "type Table{n:04} {{ id: ID query: Query other: Table{next:04} }}\n"
        ));
    }
    let schema = Schema::from_sdl(sdl.as_bytes()).unwrap();
    let started = std::time::Instant::now();
    let cycles = schema.cycles();
    let took = started.elapsed();
    // Query and any table name each other: the shortest are found.
    assert_eq!(cycles.found.len(), MAX_CYCLES);
    assert_eq!(
        cycles.found[0].to_string(),
        "Query.all0 > Table0000.query > Query"
    );
    assert!(cycles.more);
    // Seconds before the lists were made once, also in an unoptimised
    // build; well under one now.
    assert!(took < std::time::Duration::from_secs(3), "{took:?}");
}

/// Two variables of a document may not share a name: an operation with the
/// arguments `line` and `line_1` gets another prefix for the copies.
#[test]
fn the_copies_variables_never_take_the_name_of_another_argument() {
    let schema = Schema::from_sdl(
        b"type Query { v: Int } \
          type Mutation { add(line: String!, line_1: String, line__2: Int): Int }",
    )
    .unwrap();
    let batch = schema
        .alias_batch(
            OperationKind::Mutation,
            "add",
            1,
            "line",
            &lines(&["a", "b"]),
            5,
        )
        .unwrap();
    assert_eq!(
        batch.built.query,
        "mutation add_batch($line_1: String, $line__2: Int, $line___1: String!, $line___2: String!) {
  add_1: add(line: $line___1, line_1: $line_1, line__2: $line__2)
  add_2: add(line: $line___2, line_1: $line_1, line__2: $line__2)
}"
    );
    let declared: Vec<&str> = batch.built.query[..batch.built.query.find(')').unwrap()]
        .split('$')
        .skip(1)
        .map(|v| v.split(':').next().unwrap())
        .collect();
    let distinct: std::collections::BTreeSet<&str> = declared.iter().copied().collect();
    assert_eq!(declared.len(), distinct.len(), "{declared:?}");
    assert_eq!(
        batch.built.variables.as_object().unwrap().len(),
        declared.len()
    );
}

/// The document is written out by hand: the way from Query to the cycle,
/// the cycle twice, `__typename` at the bottom.
#[test]
fn a_query_follows_a_cycle_as_often_as_asked() {
    let shop = shop();
    let cycles = shop.cycles();
    let friends = &cycles.found[0];
    assert_eq!(friends.to_string(), "User.friends > User");
    let built = shop.cycle_query(friends, 3).unwrap();
    assert_eq!(
        built.query,
        "query User_cycle {\n  me {\n    friends {\n      friends {\n        friends {\n          __typename\n        }\n      }\n    }\n  }\n}"
    );
    assert_eq!(built.variables, json!({}));
    assert_eq!(
        (built.kind, built.name.as_str()),
        (OperationKind::Query, "User_cycle")
    );

    // A cycle of two types, entered where the Query type reaches it first:
    // at User, though the cycle is written from Post.
    let posts = &cycles.found[2];
    assert_eq!(posts.to_string(), "Post.author > User.posts > Post");
    let built = shop.cycle_query(posts, 2).unwrap();
    assert_eq!(
        built.query,
        "query User_cycle {\n  me {\n    posts {\n      author {\n        posts {\n          author {\n            __typename\n          }\n        }\n      }\n    }\n  }\n}"
    );
}

#[test]
fn a_cycle_query_gives_what_must_be_given_and_goes_through_a_union() {
    // The only way in needs an argument, and the cycle passes a union and
    // a field with an argument of its own.
    let schema = Schema::from_sdl(
        b"type Query { node(id: ID!, lang: String): Node } union Node = Folder | File \
          type Folder { children(first: Int!, after: String): [Node!]! } type File { name: String }",
    )
    .unwrap();
    let cycles = schema.cycles();
    assert_eq!(
        cycles.found[0].to_string(),
        "Folder.children > Node ... on Folder"
    );
    let built = schema.cycle_query(&cycles.found[0], 2).unwrap();
    assert_eq!(
        built.query,
        "query Node_cycle($id: ID!, $first: Int!) {\n  node(id: $id) {\n    ... on Folder {\n      children(first: $first) {\n        ... on Folder {\n          children(first: $first) {\n            __typename\n          }\n        }\n      }\n    }\n  }\n}"
    );
    assert_eq!(built.variables, json!({"id": "1", "first": 1}));
    // The braces close.
    assert_eq!(
        built.query.matches('{').count(),
        built.query.matches('}').count()
    );
}

#[test]
fn a_cycle_query_has_its_limits() {
    let shop = shop();
    let cycles = shop.cycles();
    let friends = &cycles.found[0];
    // No rounds is one round; a million stops at the deepest nesting.
    assert_eq!(
        shop.cycle_query(friends, 0)
            .unwrap()
            .query
            .matches("friends")
            .count(),
        1
    );
    let deep = shop.cycle_query(friends, 1_000_000).unwrap();
    assert_eq!(deep.query.matches("friends").count(), MAX_CYCLE_DEPTH - 1);
    // A cycle no query reaches cannot be followed.
    let island =
        Schema::from_sdl(b"type Query { n: Int } type A { b: B } type B { a: A }").unwrap();
    let cycles = island.cycles();
    assert_eq!(cycles.found.len(), 1);
    assert_eq!(
        island.cycle_query(&cycles.found[0], 3),
        Err(GraphqlError::CycleUnreachable("A.b > B.a > A".into()))
    );
    assert_eq!(
        shop.cycle_query(&Cycle(Vec::new()), 3)
            .map(|b| b.query)
            .ok(),
        None
    );
}

#[test]
fn names_that_are_worth_a_look_are_listed_by_what_they_point_at() {
    let schema = Schema::from_sdl(
        b"type Query { me: User  userByEmail(email: String!): User  exportFile(path: String!): String  monkey: Int  tests: Int } \
          type Mutation { resetPassword(token: String!, new_password: String!): Boolean  deleteUser(id: ID!): Boolean  setWebhook(url: String!): Boolean } \
          type User { id: ID!  name: String  passwordHash: String  isAdmin: Boolean  apiKeys: [String!]  keyboard: String } \
          type AdminPanel { debug: Boolean } \
          input Login { user: String!  pwd: String! }",
    )
    .unwrap();
    let (found, more) = schema.points_of_interest();
    assert!(!more);
    let got: Vec<String> = found
        .iter()
        .map(|p| format!("{}: {}", p.category, p.place))
        .collect();
    assert_eq!(
        got,
        [
            "Addresses the server may call: Mutation.setWebhook",
            "Addresses the server may call: Mutation.setWebhook(url)",
            "Credentials: Login.pwd",
            "Credentials: Mutation.resetPassword",
            "Credentials: Mutation.resetPassword(new_password)",
            "Credentials: User.passwordHash",
            "Debug and internals: AdminPanel.debug",
            "Debug and internals: Query.tests",
            "Deletes and resets: Mutation.deleteUser",
            "Files and paths: Query.exportFile",
            "Files and paths: Query.exportFile(path)",
            "Personal data: Query.userByEmail",
            "Personal data: Query.userByEmail(email)",
            "Roles and access: AdminPanel",
            "Roles and access: User.isAdmin",
            "Tokens and keys: Mutation.resetPassword(token)",
            "Tokens and keys: User.apiKeys",
        ]
    );
    // A word inside another word is not a find.
    assert!(
        !got.iter()
            .any(|g| g.contains("monkey") || g.contains("keyboard"))
    );
    assert_eq!(
        words_of("resetAPIToken2Fast_now"),
        ["reset", "apitoken2", "fast", "now"]
    );
    // A schema with nothing of the kind has an empty list.
    let plain =
        Schema::from_sdl(b"type Query { books: [Book] } type Book { title: String }").unwrap();
    assert_eq!(plain.points_of_interest(), (Vec::new(), false));
}
