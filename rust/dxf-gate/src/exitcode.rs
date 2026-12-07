//! Exit-code precedence shared by every command: 13 > 11 > 10 > 12 > 0.

/// Rank of an exit code in the precedence order (higher wins). Unknown non-zero codes rank as 12.
pub fn rank(code: i32) -> u8 {
    match code {
        13 => 4,
        11 => 3,
        10 => 2,
        0 => 0,
        _ => 1,
    }
}

/// Combine two outcomes: the one with the higher precedence wins.
pub fn worst(a: i32, b: i32) -> i32 {
    if rank(b) > rank(a) {
        b
    } else {
        a
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn precedence_is_total_and_ordered() {
        let order = [13, 11, 10, 12, 0];
        for (i, a) in order.iter().enumerate() {
            for (j, b) in order.iter().enumerate() {
                let want = if i <= j { *a } else { *b };
                assert_eq!(worst(*a, *b), want, "{} vs {}", a, b);
                assert_eq!(worst(*b, *a), want, "{} vs {} (commuted)", b, a);
            }
        }
    }
}
