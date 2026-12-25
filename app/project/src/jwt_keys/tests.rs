// Tests of `jwt_keys::tests` that open a project file.

use super::*;
use crate::net::Shared;

#[test]
fn the_store_is_saved_with_the_project_and_left_out_of_exported_settings() {
    let shared = Shared::in_memory();
    store(&shared)
        .update(|k| k.add("s", "abc", true, false))
        .unwrap();
    let saved = crate::project::capture_engine(&shared);
    assert_eq!(saved.jwt_keys.keys.len(), 1);
    assert!(crate::project::settings_only(&saved).jwt_keys.is_empty());

    let other = Shared::in_memory();
    crate::project::apply_engine_content(&other, &saved);
    assert_eq!(current(&other).keys, current(&shared).keys);
}
