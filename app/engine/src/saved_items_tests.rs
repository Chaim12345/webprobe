use super::*;
use crate::net::{AUTH_ACTION, SIGN_ACTION, SessionRule};
use crate::signing::{Hawk, Signing};

const SECRET: &str = "secret-of-the-test";

struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> (Folder, Library) {
        let at = std::env::temp_dir().join(format!("wp-saved-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&at);
        (Folder(at.clone()), Library::at(at))
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn rule(action: &str, value: &str) -> SessionRule {
    SessionRule {
        name: "rule".into(),
        action: action.into(),
        value: value.into(),
        host_match: "shop.test".into(),
        tools: vec!["Repeater".into()],
        ..SessionRule::new()
    }
}

/// Through a file and into another rule, with the file's text.
fn round_trip(from: &SessionRule, keep: bool) -> (SessionRule, String, SavedAction) {
    let (folder, library) = Folder::new(&format!("{}-{keep}", from.action.replace(' ', "-")));
    let kind = Kind::SessionAction;
    library
        .save(kind, "one", SavedAction::of(from, keep))
        .unwrap();
    let text = std::fs::read_to_string(folder.0.join("session-actions/one.json")).unwrap();
    let saved: SavedAction = library.load(kind, "one").unwrap();
    let mut into = SessionRule {
        name: "other".into(),
        host_match: "api.test".into(),
        ..SessionRule::new()
    };
    saved.put_into(&mut into);
    (into, text, saved)
}

#[test]
fn an_action_moves_and_the_scope_of_the_rule_stays() {
    let (got, text, saved) = round_trip(&rule("run macro", "log in"), false);
    assert_eq!(
        (got.action.as_str(), got.value.as_str()),
        ("run macro", "log in")
    );
    assert_eq!(
        (got.name.as_str(), got.host_match.as_str()),
        ("other", "api.test")
    );
    assert_eq!(got.tools, SessionRule::new().tools);
    assert!(!text.contains("shop.test"), "{text}");
    assert_eq!(saved.to_do(&[]), ["this project has no macro \"log in\""]);
    assert!(saved.to_do(&["log in".into()]).is_empty());
}

#[test]
fn a_fixed_value_is_saved_only_when_asked() {
    let fixed = rule("set header", &format!("X-Key: {SECRET}"));
    let (got, text, saved) = round_trip(&fixed, false);
    assert_eq!(got.value, "X-Key:");
    assert!(!text.contains(SECRET), "{text}");
    assert_eq!(saved.to_do(&[]).len(), 1);
    let (got, _, saved) = round_trip(&fixed, true);
    assert_eq!(got.value, fixed.value);
    assert!(saved.left_out.is_empty());
    // What a macro fills in is no secret.
    let filled = rule("set header", "Authorization: Bearer {token}");
    assert!(!has_fixed_value(&filled));
    assert_eq!(round_trip(&filled, false).0.value, filled.value);
}

#[test]
fn signing_and_authentication_are_saved_without_their_secrets() {
    let mut signed = rule(SIGN_ACTION, "");
    signed.sign = Some(Signing::Hawk(Hawk {
        id: "tester".into(),
        key: SECRET.into(),
        ..Hawk::default()
    }));
    let (got, text, saved) = round_trip(&signed, true);
    assert!(text.contains("tester") && !text.contains(SECRET), "{text}");
    assert!(matches!(&got.sign, Some(Signing::Hawk(h)) if h.id == "tester" && h.key.is_empty()));
    assert_eq!(saved.left_out.len(), 1);

    let bearer = crate::authn::Bearer {
        token: SECRET.into(),
        fetch: None,
    };
    let mut login = rule(AUTH_ACTION, "");
    login.auth = Some(crate::authn::Credential::Bearer(bearer).into());
    let (got, text, saved) = round_trip(&login, true);
    assert!(got.auth.is_some());
    assert!(!text.contains(SECRET), "{text}");
    assert_eq!(saved.left_out.len(), 1);

    // Another action: the settings it had before are not carried along.
    login.action = "use cookie jar".into();
    let (got, _, saved) = round_trip(&login, false);
    assert!(got.auth.is_none() && saved.left_out.is_empty());
}

#[test]
fn names_are_listed_replaced_and_kept_apart() {
    let (folder, library) = Folder::new("names");
    let kind = Kind::Recipe;
    assert!(library.names(kind).unwrap().is_empty());
    let recipe = |op: &str| Recipe::of([&Step::plain(op)]).unwrap();
    library.save(kind, "b/1", recipe("url-decode")).unwrap();
    library.save(kind, " A ", recipe("url-decode")).unwrap();
    library.save(kind, "A", recipe("base64-decode")).unwrap();
    assert_eq!(library.names(kind).unwrap(), ["A", "b/1"]);
    assert_eq!(
        library.load::<Recipe>(kind, "A").unwrap(),
        recipe("base64-decode")
    );
    assert!(matches!(
        library.save(kind, "b:1", recipe("url-decode")),
        Err(SavedError::Taken(n)) if n == "b/1"
    ));
    assert!(matches!(
        library.save(kind, "  ", recipe("url-decode")),
        Err(SavedError::NoName)
    ));
    assert!(library.names(Kind::SessionAction).unwrap().is_empty());

    std::fs::write(
        folder.0.join("recipes/broken.json"),
        format!("{{\"{SECRET}"),
    )
    .unwrap();
    assert_eq!(library.names(kind).unwrap().len(), 2);
    let error = library.load::<Recipe>(kind, "broken").unwrap_err();
    assert!(matches!(error, SavedError::Unreadable(_)));
    assert!(!error.to_string().contains(SECRET));

    library.remove(kind, "A").unwrap();
    library.remove(kind, "A").unwrap();
    assert_eq!(library.names(kind).unwrap(), ["b/1"]);
    assert!(matches!(
        library.load::<Recipe>(kind, "A"),
        Err(SavedError::Missing(_))
    ));
}

#[cfg(unix)]
#[test]
fn only_the_owner_reads_a_file() {
    use std::os::unix::fs::PermissionsExt as _;
    let (folder, library) = Folder::new("mode");
    let recipe = Recipe::of([&Step::plain("md5")]).unwrap();
    library.save(Kind::Recipe, "one", recipe).unwrap();
    let file = std::fs::metadata(folder.0.join("recipes/one.json")).unwrap();
    assert_eq!(file.permissions().mode() & 0o777, 0o600);
}

#[test]
fn a_recipe_asks_for_the_keys_it_left_out() {
    let step = |op: &str, args: &[&str]| Step {
        op: op.into(),
        args: args.iter().map(|a| (*a).to_string()).collect(),
    };
    let steps = [
        step("base64-decode", &[]),
        step("aes-decrypt", &[SECRET, "ECB", "", ""]),
        step("replace", &["a", "b"]),
        step("jwt", &["none", ""]),
    ];
    let recipe = Recipe::of(&steps).unwrap();
    let asks: Vec<bool> = recipe.steps.iter().map(|s| s.ask).collect();
    assert_eq!(asks, [false, true, false, false]);
    assert_eq!(recipe.steps[1].args, ["", "ECB", "", ""]);
    assert_eq!(recipe.steps[2].args, ["a", "b"]);
    assert!(!serde_json::to_string(&recipe).unwrap().contains(SECRET));
    // The name of a stored key is no secret: it stays and nothing is asked.
    let named = [
        step("hmac-sha256", &["key:signing", "raw"]),
        step("jwt", &["HS256", "key:signing"]),
        step("hmac-sha256", &["text:key:signing"]),
    ];
    let recipe = Recipe::of(&named).unwrap();
    let asks: Vec<bool> = recipe.steps.iter().map(|s| s.ask).collect();
    assert_eq!(asks, [false, false, true]);
    assert_eq!(recipe.steps[0].args, ["key:signing", "raw"]);
    assert_eq!(recipe.steps[1].args, ["HS256", "key:signing"]);
    assert_eq!(recipe.steps[2].args, [""]);
    let many = vec![Step::plain("md5"); MAX_STEPS + 1];
    assert!(matches!(Recipe::of(&many), Err(SavedError::TooLong)));
}
