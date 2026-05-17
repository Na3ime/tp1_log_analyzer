#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedLogin {
    pub user: String,
    pub ip: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseOutcome {
    Failed(FailedLogin),
    Ignored,
    Malformed,
}

pub fn parse_line(line: &str) -> ParseOutcome {
    if line.contains("Accepted password") {
        return ParseOutcome::Ignored;
    }

    let parts: Vec<&str> = line.split_whitespace().collect();

    // Failed password for invalid user
    if line.contains("Failed password for invalid user") {
        if let Some(user_index) = parts.iter().position(|&x| x == "user")
            && user_index + 1 < parts.len()
        {
            let user = parts[user_index + 1].to_string();

            if let Some(from_index) = parts.iter().position(|&x| x == "from")
                && from_index + 1 < parts.len()
            {
                let ip = parts[from_index + 1].to_string();

                return ParseOutcome::Failed(FailedLogin { user, ip });
            }
        }

        return ParseOutcome::Malformed;
    }

    // Failed password for root/admin/etc
    if line.contains("Failed password for") {
        if let Some(for_index) = parts.iter().position(|&x| x == "for")
            && for_index + 1 < parts.len()
        {
            let user = parts[for_index + 1].to_string();

            if let Some(from_index) = parts.iter().position(|&x| x == "from")
                && from_index + 1 < parts.len()
            {
                let ip = parts[from_index + 1].to_string();

                return ParseOutcome::Failed(FailedLogin { user, ip });
            }
        }

        return ParseOutcome::Malformed;
    }

    // Invalid user
    if line.contains("Invalid user") {
        if let Some(user_index) = parts.iter().position(|&x| x == "user")
            && user_index + 1 < parts.len()
        {
            let user = parts[user_index + 1].to_string();

            if let Some(from_index) = parts.iter().position(|&x| x == "from")
                && from_index + 1 < parts.len()
            {
                let ip = parts[from_index + 1].to_string();

                return ParseOutcome::Failed(FailedLogin { user, ip });
            }
        }

        return ParseOutcome::Malformed;
    }

    ParseOutcome::Malformed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_failed_login_normal_user() {
        let line = "Jan 10 sshd: Failed password for root from 1.1.1.1";
        let result = parse_line(line);

        match result {
            ParseOutcome::Failed(event) => {
                assert_eq!(event.user, "root");
                assert_eq!(event.ip, "1.1.1.1");
            }
            _ => panic!("Expected Failed"),
        }
    }

    #[test]
    fn test_failed_login_invalid_user() {
        let line = "Jan 10 sshd: Failed password for invalid user admin from 2.2.2.2";
        let result = parse_line(line);

        match result {
            ParseOutcome::Failed(event) => {
                assert_eq!(event.user, "admin");
                assert_eq!(event.ip, "2.2.2.2");
            }
            _ => panic!("Expected Failed"),
        }
    }

    #[test]
    fn test_accepted_login_ignored() {
        let line = "Accepted password for student from 1.1.1.1";
        let result = parse_line(line);

        assert_eq!(result, ParseOutcome::Ignored);
    }

    #[test]
    fn test_malformed_line() {
        let line = "BAD LINE";
        let result = parse_line(line);

        assert_eq!(result, ParseOutcome::Malformed);
    }
}
