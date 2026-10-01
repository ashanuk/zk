use std::fs;
use std::path::Path;

fn check_dir_for_suppressions(dir: &Path, bad_patterns: &[&str]) {
    if !dir.exists() {
        return;
    }

    let mut violations = Vec::new();

    for entry in fs::read_dir(dir).expect("Failed to read directory") {
        let entry = entry.expect("Failed to read directory entry");
        let path = entry.path();

        if path.is_dir() {
            // Recursively check subdirectories
            check_dir_for_suppressions(&path, bad_patterns);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let content = fs::read_to_string(&path).expect("Failed to read file");
            for (line_idx, line) in content.lines().enumerate() {
                for pattern in bad_patterns {
                    if line.contains(pattern) {
                        violations.push(format!(
                            "File {} contains forbidden pattern '{}' at line {}",
                            path.display(),
                            pattern,
                            line_idx + 1
                        ));
                    }
                }
            }
        }
    }

    if !violations.is_empty() {
        panic!(
            "Code quality constraint violated! Suppressions found:\n{}",
            violations.join("\n")
        );
    }
}

#[test]
fn test_no_clippy_suppressions_in_workspace() {
    let bad_patterns = [
        "#[allow(clippy::too_many_arguments)]",
        "#[allow(clippy::needless_range_loop)]",
    ];

    // Check all crates in the workspace
    let crates = [
        "zk-core",
        "zk-authority",
        "zk-prover",
        "zk-verifier",
        "zk-server",
    ];

    // We are running from within crates/zk-verifier usually, so workspace root is ../..
    // However, cargo test could run from workspace root or crate root.
    let workspace_root = if Path::new("crates").exists() {
        Path::new(".")
    } else {
        Path::new("../..")
    };

    for crate_name in crates {
        let src_path = workspace_root.join("crates").join(crate_name).join("src");
        check_dir_for_suppressions(&src_path, &bad_patterns);
    }
}
