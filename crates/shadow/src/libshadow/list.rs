//! `lib/list.c`: group member lists.

/// `add_list()`: `member` appended unless it's there already.
pub fn add_list(list: &[Vec<u8>], member: &[u8]) -> Vec<Vec<u8>> {
    let mut v = list.to_vec();
    if !v.iter().any(|m| m == member) {
        v.push(member.to_vec());
    }
    v
}

/// `del_list()`: every copy of `member` taken out.
pub fn del_list(list: &[Vec<u8>], member: &[u8]) -> Vec<Vec<u8>> {
    list.iter().filter(|m| m.as_slice() != member).cloned().collect()
}

/// `is_on_list()`.
pub fn is_on_list(list: &[Vec<u8>], member: &[u8]) -> bool {
    list.iter().any(|m| m == member)
}

/// `comma_to_list()`: "" is no members; otherwise every field between commas, empty
/// ones included.
pub fn comma_to_list(comma: &[u8]) -> Vec<Vec<u8>> {
    let comma = crate::libshadow::strtok::c_str(comma);
    if comma.is_empty() {
        return Vec::new();
    }
    comma.split(|&c| c == b',').map(|f| f.to_vec()).collect()
}
