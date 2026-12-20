//! Montoya `bambda().importBambda(text)`: an extension adds a script to the
//! Bambda library. Import only stores the script, as the library's own
//! import does: it is never compiled or run here, and it stays off until the
//! user enables it (R-16). An id already in the library is not replaced.
use webprobe_bambda::bambda_library::{Error, Script, Store};

/// Store `text` (the contents of a `.bambda` file) in `store`. The returned
/// list is what could not be imported: empty means the script was added.
pub fn import_into(store: &Store, text: &str) -> Vec<String> {
    let script = match Script::from_yaml(text) {
        Ok(script) => script,
        Err(e) => return vec![e.to_string()],
    };
    match store.save(&script, false) {
        Ok(()) => Vec::new(),
        Err(Error::Conflict) => vec![format!(
            "A script with id {} is already in the library; it was not replaced.",
            script.id
        )],
        Err(e) => vec![e.to_string()],
    }
}

fn import(text: &str) -> Vec<String> {
    import_into(&Store::default_store(), text)
}

/// Make [`import`] the answer to the extension bridge's `bambda.import`
/// (start-up).
pub fn register() {
    crate::ext_calls::register_bambda_import(import);
}

#[cfg(test)]
mod tests {
    use super::*;
    use webprobe_bambda::bambda_library::Function;

    fn temp_store(tag: &str) -> Store {
        let dir =
            std::env::temp_dir().join(format!("wp-bambda-import-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Store::new(dir)
    }

    #[test]
    fn a_valid_script_is_stored_once_and_never_replaced() {
        let store = temp_store("valid");
        let script = Script::new(
            "Server header".into(),
            Function::ViewFilter,
            "return requestResponse.hasResponse();".into(),
        );
        let text = script.to_yaml().unwrap();
        assert!(import_into(&store, &text).is_empty());
        let loaded = store.load().unwrap();
        assert_eq!(loaded.scripts.len(), 1);
        assert_eq!(loaded.scripts[0].id, script.id);
        assert!(
            !store.is_enabled(&loaded.scripts[0]),
            "an imported script starts off"
        );
        let again = import_into(&store, &text);
        assert_eq!(again.len(), 1, "{again:?}");
        assert!(again[0].contains("already in the library"), "{again:?}");
        let _ = std::fs::remove_dir_all(store.directory());
    }

    #[test]
    fn text_that_is_not_a_bambda_is_reported_not_stored() {
        let store = temp_store("junk");
        let errors = import_into(&store, "this is not yaml: [");
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(!store.directory().exists() || store.load().unwrap().scripts.is_empty());
        let _ = std::fs::remove_dir_all(store.directory());
    }
}
