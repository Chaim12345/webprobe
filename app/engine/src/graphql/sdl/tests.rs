//! The reader against the GraphQL specification's own examples
//! (`sdl_spec_examples.json`, taken from the specification's text by
//! `scripts/graphql-spec-examples.py`), against the introspection fixture,
//! and against files that are not schemas.

use serde_json::Value;

use super::super::fixture_tests::fixture;
use super::super::{OperationKind, WsProtocol};
use super::*;

fn spec_examples() -> Vec<(u64, String)> {
    let all: Value = serde_json::from_str(include_str!("../sdl_spec_examples.json")).unwrap();
    all["examples"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                e["example"].as_u64().unwrap(),
                e["text"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

fn example(number: u64) -> String {
    spec_examples()
        .into_iter()
        .find(|(n, _)| *n == number)
        .unwrap_or_else(|| panic!("no example {number}"))
        .1
}

fn shown(schema: &Schema) -> Vec<String> {
    schema
        .operations()
        .iter()
        .map(|o| {
            format!(
                "{} {}({}): {}",
                o.kind.keyword(),
                o.name,
                o.args_text(),
                o.returns
            )
        })
        .collect()
}

#[test]
fn every_schema_example_of_the_specification_is_read() {
    let examples = spec_examples();
    assert_eq!(examples.len(), 44);
    for (number, text) in &examples {
        let read = read_document(text.as_bytes())
            .unwrap_or_else(|e| panic!("example {number}: {e}\n{text}"));
        assert!(
            !read.types.is_empty() || read.schema_block || text.contains("directive @"),
            "example {number} defined nothing"
        );
    }
}

/// Example 36: descriptions on everything, arguments, an enum, a schema
/// block.
#[test]
fn the_described_schema_of_the_specification_gives_its_operation() {
    let schema = parse(example(36).as_bytes()).unwrap();
    assert_eq!(
        shown(&schema),
        ["query translate(fromLanguage: Language, toLanguage: Language, text: String): String"]
    );
    let built = schema.build(OperationKind::Query, "translate", 3).unwrap();
    assert_eq!(
        built.query,
        "query translate($fromLanguage: Language, $toLanguage: Language, $text: String) {\n  translate(fromLanguage: $fromLanguage, toLanguage: $toLanguage, text: $text)\n}"
    );
    // The first enum value stands in for the argument.
    assert_eq!(built.variables["fromLanguage"], "EN");
}

/// Example 40: root types under other names. Example 38: the usual name
/// without a schema block.
#[test]
fn root_types_come_from_the_schema_block_or_their_usual_names() {
    let schema = parse(example(40).as_bytes()).unwrap();
    assert_eq!(
        shown(&schema),
        [
            "query someField(): String",
            "mutation setSomeField(to: String): String"
        ]
    );
    assert_eq!(
        shown(&parse(example(38).as_bytes()).unwrap()),
        ["query myName(): String"]
    );
    // A schema block decides: a type that happens to be called Mutation is
    // not a root when the block does not name it.
    let text = "schema { query: Q } type Q { a: Int } type Mutation { b: Int }";
    assert_eq!(shown(&parse(text.as_bytes()).unwrap()), ["query a(): Int"]);
    // Scalars alone are no schema to make requests from.
    assert_eq!(
        parse(example(42).as_bytes()).err(),
        Some(GraphqlError::NoRoots)
    );
}

/// Examples 101, 126 and 167: the specification's dog schema with its two
/// extensions of Query. Interfaces and unions select through their members.
#[test]
fn interfaces_unions_and_extensions_of_the_dog_schema_are_put_together() {
    let text = [example(101), example(126), example(167)].join("\n");
    let schema = parse(text.as_bytes()).unwrap();
    assert_eq!(
        shown(&schema),
        [
            "query dog(): Dog",
            "query human(): Human",
            "query pet(): Pet",
            "query catOrDog(): CatOrDog",
            "query findDog(complex: ComplexInput): Dog",
            "query booleanList(booleanListArg: [Boolean!]): Boolean",
        ]
    );
    let pet = schema.build(OperationKind::Query, "pet", 2).unwrap();
    // Pet's possible types are the two object types that implement it, in
    // the file's order. A field that needs an argument (doesKnowCommand) is
    // left out of a selection.
    assert_eq!(
        pet.query,
        "query pet {\n  pet {\n    name\n    ... on Dog {\n      nickname\n      barkVolume\n      isHouseTrained\n      owner {\n        name\n      }\n    }\n    ... on Cat {\n      nickname\n      meowVolume\n    }\n    __typename\n  }\n}"
    );
    let either = schema.build(OperationKind::Query, "catOrDog", 2).unwrap();
    assert!(either.query.contains("... on Cat {") && either.query.contains("... on Dog {"));
    let find = schema.build(OperationKind::Query, "findDog", 1).unwrap();
    assert_eq!(
        find.variables,
        serde_json::json!({"complex": {"name": "string", "owner": "string"}})
    );
}

/// The introspection fixture written as a schema file gives the same
/// operations and, for each, the same document and variables.
#[test]
fn a_schema_file_and_an_introspection_answer_of_one_schema_agree() {
    let text = r#"
        # The blog of the fixture.
        type Query {
          me: User
          user(id: ID!, role: Role): User
          search(filter: Filter, tags: [String!]): Result
          version: String
        }
        type Mutation { createPost(input: PostInput!): Post }
        type User {
          id: ID!
          name: String
          friends: [User]
          posts(first: Int): [Post]
          secret(code: String!): String
        }
        type Post { id: ID!, author: User, name: Int }
        union Result = User | Post
        enum Role { ADMIN USER }
        input Filter { text: String, and: Filter, min: Int }
        input PostInput { title: String!, tags: [String], score: Float, draft: Boolean }
    "#;
    let from_file = Schema::from_text(text.as_bytes()).unwrap();
    let from_answer = Schema::from_json(fixture().to_string().as_bytes()).unwrap();
    assert_eq!(from_file.operations(), from_answer.operations());
    assert_eq!(from_file.operations().len(), 5);
    for operation in from_answer.operations() {
        for depth in [1, 3] {
            assert_eq!(
                from_file.build(operation.kind, &operation.name, depth),
                from_answer.build(operation.kind, &operation.name, depth),
                "{} at depth {depth}",
                operation.name
            );
        }
    }
}

#[test]
fn subscriptions_are_listed_built_and_given_their_websocket_messages() {
    let text = r#"
        type Query { version: String }
        type Subscription {
          "A new message in a room."
          messageAdded(room: ID!, after: Int = 0): Message
        }
        type Message { id: ID! text: String }
    "#;
    let schema = Schema::from_document(text.as_bytes()).unwrap();
    assert_eq!(
        shown(&schema),
        [
            "query version(): String",
            "subscription messageAdded(room: ID!, after: Int): Message"
        ]
    );
    let args = &schema.operations()[1].args;
    assert!(args[0].required && !args[1].required);
    let built = schema
        .build(OperationKind::Subscription, "messageAdded", 2)
        .unwrap();
    assert_eq!(
        built.query,
        "subscription messageAdded($room: ID!, $after: Int) {\n  messageAdded(room: $room, after: $after) {\n    id\n    text\n  }\n}"
    );
    let [init, start] = built.websocket_messages(WsProtocol::TransportWs);
    assert_eq!(init, r#"{"payload":{},"type":"connection_init"}"#);
    let start: Value = serde_json::from_str(&start).unwrap();
    assert_eq!(start["type"], "subscribe");
    assert_eq!(start["id"], "1");
    assert_eq!(start["payload"]["query"], built.query);
    assert_eq!(start["payload"]["variables"]["room"], "1");
    let [_, legacy] = built.websocket_messages(WsProtocol::LegacyWs);
    assert!(legacy.contains(r#""type":"start""#));
    assert_eq!(
        WsProtocol::TransportWs.subprotocol(),
        "graphql-transport-ws"
    );
    assert_eq!(WsProtocol::LegacyWs.subprotocol(), "graphql-ws");

    // An introspection answer names its subscription type too.
    let mut answer = fixture();
    answer["data"]["__schema"]["subscriptionType"] = serde_json::json!({"name": "User"});
    let schema = Schema::from_json(answer.to_string().as_bytes()).unwrap();
    assert_eq!(schema.operations().len(), 10);
    assert_eq!(schema.operations()[5].kind, OperationKind::Subscription);
}

#[test]
fn a_file_that_is_not_a_schema_says_where_and_why() {
    let at = |text: &str| match Schema::from_sdl(text.as_bytes()) {
        Err(GraphqlError::Sdl {
            line,
            column,
            problem,
        }) => (line, column, problem),
        other => panic!("{text:?} gave {other:?}"),
    };
    assert_eq!(
        at("type Query {\n  a: \n}"),
        (3, 1, "a type was expected, not \"}\"".to_string())
    );
    assert_eq!(at("type Query { a: [Int }").1, 22);
    assert!(
        at("typo Query { a: Int }")
            .2
            .contains("\"typo\" does not start a definition")
    );
    assert!(
        at("type Query { a: Int } type Query { b: Int }")
            .2
            .contains("defined twice")
    );
    assert!(
        at("type A { a: Int } enum A { B }")
            .2
            .contains("two kinds of type, object and enum")
    );
    assert!(
        at("type Query { a: \"\"\"never closed }")
            .2
            .contains("a string is not closed")
    );
    assert!(
        at("type Query { a(b: Int = [1, [2 ): Int }")
            .2
            .contains("\")\" closes a bracket that is not closed itself")
    );
    assert!(
        at("type Query { a(b: Int = [1, [2")
            .2
            .contains("a bracket is not closed")
    );
    assert!(
        at("type Query { a: Int } \u{1}")
            .2
            .contains("no schema is written with")
    );
    assert!(
        at("schema { queries: Query }")
            .2
            .contains("query, mutation or subscription")
    );
    assert!(
        at("directive @a(b: Int) FIELD")
            .2
            .contains("\"on\" was expected")
    );
    assert!(
        at(&format!(
            "type Q {{ a: {}Int{} }}",
            "[".repeat(14),
            "]".repeat(14)
        ))
        .2
        .contains("more than 12 deep")
    );
    // The column counts characters.
    assert_eq!(
        at("# \u{e9}\u{e9}\n\"\u{e9}\" type Q { \u{e9}: Int }").1,
        14
    );
    assert_eq!(
        Schema::from_sdl(b"# nothing\n").err(),
        Some(GraphqlError::NoTypes)
    );
    assert_eq!(
        Schema::from_sdl(b"query { a }").err(),
        Some(GraphqlError::NoTypes)
    );
    // JSON is told from a schema file by its first character.
    assert!(matches!(
        Schema::from_text(b"  {\"data\": 1}"),
        Err(GraphqlError::NoSchema)
    ));
    assert!(matches!(
        Schema::from_text(b"{ broken"),
        Err(GraphqlError::NotJson(_))
    ));
}

#[test]
fn what_requests_do_not_need_is_read_over() {
    let text = "\u{feff}\"\"\"\nThe \\\"\"\" schema\n\"\"\"\nschema @a(b: {c: [1, 2.5e3, \"}\", $v]}) { query: Q }\n\
        directive @a(b: In = {c: []}) repeatable on SCHEMA | FIELD_DEFINITION\n\
        scalar Date @specifiedBy(url: \"https://example.test/}{\")\n\
        type Q implements & N & M @a {\n  \"\"\"one\"\"\" one(\n    \"the id\" id: ID = \"x)\" @a, flag: Boolean = true\n  ): [[Date!]!]! @deprecated(reason: \"no\")\n}\n\
        interface N { one: Int } interface M implements N { one: Int }\n\
        extend type Q { two(e: E = B): Int }\n\
        enum E { A @deprecated, B }\n\
        extend enum E { C }\n\
        input In { c: [Int] = [1], d: In }\n\
        extend input In { e: E = A }\n\
        extend union U = Q\n\
        extend schema @a\n\
        fragment f on Q { ...g @include(if: $x) one(id: \"}\") }\n\
        query ($x: Boolean = false, $y: [Int] = [1]) { one }\n";
    let schema = Schema::from_sdl(text.as_bytes()).unwrap();
    assert_eq!(
        shown(&schema),
        [
            "query one(id: ID, flag: Boolean): [[Date!]!]!",
            "query two(e: E): Int"
        ]
    );
    let read = read_document(text.as_bytes()).unwrap();
    assert_eq!(read.types["E"].values, ["A", "B", "C"]);
    assert_eq!(read.types["In"].inputs.len(), 3);
    assert_eq!(read.types["U"].possible, ["Q"]);
    assert_eq!(read.types["Date"].kind, "SCALAR");
}

#[test]
fn a_large_or_hostile_file_is_read_in_bounded_time() {
    let started = std::time::Instant::now();
    // A default value nested a million deep, and a hundred thousand fields.
    let deep = format!(
        "type Query {{ a(b: Int = {}1{}): Int }}",
        "[".repeat(1_000_000),
        "]".repeat(1_000_000)
    );
    assert_eq!(
        shown(&Schema::from_sdl(deep.as_bytes()).unwrap()),
        ["query a(b: Int): Int"]
    );
    let mut wide = String::from("type Query {\n");
    for n in 0..100_000 {
        wide.push_str(&format!("  f{n}(a: Int): String\n"));
    }
    wide.push('}');
    assert_eq!(
        Schema::from_sdl(wide.as_bytes())
            .unwrap()
            .operations()
            .len(),
        100_000
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(20));
}
