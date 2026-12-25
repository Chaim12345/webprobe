//! The tree of Target > Site map, in as little memory as it takes (DL-10): a
//! project can have a million URLs, and most folders of an API hold one or two
//! things. This file uses nothing else of WebProbe, so that
//! `tests/site_tree_memory.rs` can count what the tree takes.

use std::collections::BTreeMap;

/// Whether a request path belongs under the site map node `node` (its
/// path from the root): a folder holds everything below it; a file holds
/// itself with any query, but not a longer name (`/app` is not `/apple`).
pub fn node_holds(path: &str, node: &str) -> bool {
    if node.is_empty() || node.ends_with('/') {
        return path.starts_with(node);
    }
    path.strip_prefix(node)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(['?', '#']))
}

/// One node of the site map tree.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MapNode {
    pub children: Children,
    /// The most severe issue at or under it.
    pub worst: Option<u8>,
    /// It or something below it was requested.
    pub requested: bool,
    /// Whether a host node is in scope (as of the last marking).
    pub in_scope: bool,
}

/// What is under a node, in the order of the names.
#[derive(Clone, Debug, PartialEq)]
pub struct Children(Held);

/// A map has room for eleven from the first on, which for a folder of one is
/// ten times what it needs. A list is moved at each insertion, so a long one
/// is a map.
#[derive(Clone, Debug, PartialEq)]
enum Held {
    Few(Vec<(Box<str>, MapNode)>),
    /// Boxed, or every node would have the size of a map and a tag.
    Many(Box<Long>),
}

#[derive(Clone, Debug, PartialEq)]
struct Long(BTreeMap<Box<str>, MapNode>);

/// The most in a list.
const FEW: usize = 32;

impl Default for Children {
    fn default() -> Self {
        Children(Held::Few(Vec::new()))
    }
}

impl Children {
    pub fn is_empty(&self) -> bool {
        // Nothing is ever taken out, so a map has some.
        matches!(&self.0, Held::Few(list) if list.is_empty())
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &MapNode)> {
        let (few, many) = match &self.0 {
            Held::Few(list) => (list.as_slice(), None),
            Held::Many(map) => (&[][..], Some(map)),
        };
        let few = few.iter().map(|(name, node)| (&**name, node));
        let many = many.into_iter().flat_map(|map| map.0.iter());
        few.chain(many.map(|(name, node)| (&**name, node)))
    }

    pub fn values(&self) -> impl Iterator<Item = &MapNode> {
        self.iter().map(|(_, node)| node)
    }

    fn each_mut(&mut self, change: impl FnMut(&mut MapNode)) {
        match &mut self.0 {
            Held::Few(list) => list.iter_mut().map(|(_, node)| node).for_each(change),
            Held::Many(map) => map.0.values_mut().for_each(change),
        }
    }

    pub fn get(&self, name: &str) -> Option<&MapNode> {
        match &self.0 {
            Held::Few(list) => place(list, name).ok().map(|at| &list[at].1),
            Held::Many(map) => map.0.get(name),
        }
    }

    fn get_mut(&mut self, name: &str) -> Option<&mut MapNode> {
        match &mut self.0 {
            Held::Few(list) => place(list, name).ok().map(|at| &mut list[at].1),
            Held::Many(map) => map.0.get_mut(name),
        }
    }

    /// The node called `name`, which `make` makes when there is none.
    pub fn get_or_insert_with(
        &mut self,
        name: &str,
        make: impl FnOnce() -> MapNode,
    ) -> &mut MapNode {
        if let Held::Few(list) = &mut self.0
            && list.len() == FEW
            && place(list, name).is_err()
        {
            let map = std::mem::take(list).into_iter().collect();
            self.0 = Held::Many(Box::new(Long(map)));
        }
        match &mut self.0 {
            Held::Few(list) => {
                let at = place(list, name).unwrap_or_else(|at| {
                    // Room for one, two, four and so on: left to itself a list
                    // starts with four.
                    if list.len() == list.capacity() {
                        list.reserve_exact(list.len().max(1));
                    }
                    list.insert(at, (name.into(), make()));
                    at
                });
                &mut list[at].1
            }
            Held::Many(map) => {
                let map = &mut map.0;
                // Asked first: a name is only copied for a new node.
                if !map.contains_key(name) {
                    map.insert(name.into(), make());
                }
                map.get_mut(name).expect("it was there or put there")
            }
        }
    }
}

/// Where `name` is in the list, or would be.
fn place(list: &[(Box<str>, MapNode)], name: &str) -> Result<usize, usize> {
    list.binary_search_by(|(other, _)| (**other).cmp(name))
}

impl MapNode {
    pub fn insert(&mut self, path: &str, requested: bool) {
        self.requested |= requested;
        let mut node = self;
        for segment in path_segments(path) {
            node = (node.children).get_or_insert_with(&segment, MapNode::default);
            node.requested |= requested;
        }
    }

    /// Whether the tree under this host node has `path`.
    pub fn has(&self, path: &str) -> bool {
        (path_segments(path).iter())
            .try_fold(self, |node, segment| node.children.get(segment))
            .is_some()
    }

    pub fn clear_marks(&mut self) {
        self.worst = None;
        self.children.each_mut(MapNode::clear_marks);
    }

    /// Mark the nodes an issue at `path` is at or under, this host node
    /// first.
    pub fn mark(&mut self, path: &str, rank: u8) {
        let mut node = self;
        let mut full = String::from("/");
        let mut segs = path_segments(path).into_iter();
        while node_holds(path, &full) {
            node.worst = Some(node.worst.map_or(rank, |w| w.min(rank)));
            let Some(seg) = segs.next() else { break };
            let Some(child) = node.children.get_mut(&seg) else {
                break;
            };
            full.push_str(&seg);
            node = child;
        }
    }
}

/// The most levels the tree has under a host. The tree is walked and drawn
/// one call per level, so its depth is not the server's to choose.
pub const MAX_LEVELS: usize = 32;

/// The site map tree nodes for a path: its folders (with their trailing
/// slash) and the file. The query is left out, so every query variant of
/// a path sits under one node and shows as a Contents row (#951, as Burp).
/// What is deeper than [`MAX_LEVELS`] is one node, named by the rest of the
/// path.
pub fn path_segments(path: &str) -> Vec<String> {
    let p = path.split(['?', '#']).next().unwrap_or(path);
    let mut segments: Vec<String> = Vec::new();
    // Folders keep their trailing slash, as Burp's tree shows them.
    for segment in p.split_inclusive('/').filter(|s| *s != "/") {
        let full = segments.len() == MAX_LEVELS;
        match segments.last_mut() {
            Some(rest) if full => rest.push_str(segment),
            _ => segments.push(segment.to_string()),
        }
    }
    segments
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder is a list at first and a map when it is long: the same nodes
    /// in the same order as a map alone has.
    #[test]
    fn a_folder_of_any_length_keeps_its_nodes_in_order() {
        for count in [0, 1, 2, FEW - 1, FEW, FEW + 1, 200] {
            let mut children = Children::default();
            let mut names = BTreeMap::new();
            for n in 0..count {
                // Not in their order, and each asked for twice.
                let name = format!("{}", (n * 77) % 211);
                for worst in [n as u8, 250] {
                    let made = || MapNode {
                        worst: Some(worst),
                        ..Default::default()
                    };
                    let node = children.get_or_insert_with(&name, made);
                    assert_eq!(node.worst, Some(n as u8));
                }
                names.insert(name, n as u8);
            }
            assert_eq!(children.is_empty(), count == 0);
            assert_eq!(names.len(), count);
            let listed = children.iter().map(|(name, node)| (name, node.worst));
            assert!(listed.eq(names.iter().map(|(name, n)| (name.as_str(), Some(*n)))));
            children.each_mut(|node| node.requested = true);
            for (name, n) in &names {
                let node = children.get(name).unwrap();
                assert_eq!((node.worst, node.requested), (Some(*n), true));
                assert!(children.get_mut(name).is_some());
            }
            assert!(children.get("no").is_none() && children.get_mut("no").is_none());
        }
    }
}
