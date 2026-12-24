// The registered checks are the ones the engine held before they moved out of
// it, in the same order: the order decides which of two duplicate issues is
// reported. registered_checks.txt was written from that engine's catalogue; a
// new check adds its line where it runs.

use super::*;

#[test]
fn the_registered_ids_and_their_order_are_unchanged() {
    crate::test_checks();
    let now: Vec<String> = crate::scan::check_catalogue()
        .into_iter()
        .map(|(id, _, scope)| format!("{id}|{scope}"))
        .collect();
    let expected: Vec<&str> = include_str!("../registered_checks.txt").lines().collect();
    assert_eq!(now, expected);
}
