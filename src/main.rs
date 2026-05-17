mod parser;
mod stats;

use parser::{FailedLogin, ParseOutcome, parse_line};

use std::env;
use std::fs;

fn main() {
    let args: Vec<String> = env::args().collect();

    if args.len() < 2 {
        eprintln!("Usage: cargo run -- <log_file>");
        return;
    }

    let file_path = &args[1];

    let content = match fs::read_to_string(file_path) {
        Ok(data) => data,
        Err(error) => {
            eprintln!("Error reading file: {}", error);
            return;
        }
    };

    let mut failed_events: Vec<FailedLogin> = Vec::new();

    let mut total_lines = 0;
    let mut ignored_or_malformed = 0;

    for line in content.lines() {
        total_lines += 1;

        match parse_line(line) {
            ParseOutcome::Failed(event) => {
                failed_events.push(event);
            }
            ParseOutcome::Ignored | ParseOutcome::Malformed => {
                ignored_or_malformed += 1;
            }
        }
    }

    let ip_stats = stats::count_by_ip(&failed_events);
    let user_stats = stats::count_by_user(&failed_events);

    println!("TP1 Secure Log Analyzer");
    println!("Input file: {}", file_path);

    println!("\nSummary:");
    println!("- Total lines read: {}", total_lines);
    println!("- Failed login events: {}", failed_events.len());
    println!("- Ignored or malformed lines: {}", ignored_or_malformed);

    println!("\nTop source IPs:");

    for (index, (ip, count)) in ip_stats.iter().enumerate() {
        println!("{}. {} -> {} failed attempts", index + 1, ip, count);
    }

    println!("\nTop targeted users:");

    for (index, (user, count)) in user_stats.iter().enumerate() {
        println!("{}. {} -> {} failed attempts", index + 1, user, count);
    }
}
