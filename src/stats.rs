use std::collections::HashMap;

use crate::parser::FailedLogin;

pub fn count_by_ip(events: &[FailedLogin]) -> Vec<(String, usize)> {
    let mut counts = HashMap::new();

    for event in events {
        *counts.entry(event.ip.clone()).or_insert(0) += 1;
    }

    let mut result: Vec<(String, usize)> = counts.into_iter().collect();

    result.sort_by_key(|b| std::cmp::Reverse(b.1));
    result
}

pub fn count_by_user(events: &[FailedLogin]) -> Vec<(String, usize)> {
    let mut counts = HashMap::new();

    for event in events {
        *counts.entry(event.user.clone()).or_insert(0) += 1;
    }

    let mut result: Vec<(String, usize)> = counts.into_iter().collect();

    result.sort_by_key(|b| std::cmp::Reverse(b.1));

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_count_by_ip() {
        let events = vec![
            FailedLogin {
                user: "root".to_string(),
                ip: "1.1.1.1".to_string(),
            },
            FailedLogin {
                user: "admin".to_string(),
                ip: "1.1.1.1".to_string(),
            },
        ];

        let result = count_by_ip(&events);

        assert_eq!(result[0].1, 2);
    }
}
