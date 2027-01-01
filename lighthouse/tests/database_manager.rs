use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use store::{DBColumn, KeyValueStore, StoreConfig, database::interface::BeaconNodeBackend};
use tempfile::tempdir;

const FIRST_FILE: &str = "bbx_0000000000000001.ssz";
const SECOND_FILE: &str = "bbx_0000000000000002.ssz";

fn inspect_values(dir: &Path) -> Output {
    let freezer = dir.join("freezer");
    let column = DBColumn::BeaconBlockRoots;
    {
        let db = BeaconNodeBackend::open(&StoreConfig::default(), &freezer).unwrap();
        db.put_bytes(column, &1u64.to_be_bytes(), &[42; 32])
            .unwrap();
        db.put_bytes(column, &2u64.to_be_bytes(), &[43; 32])
            .unwrap();
    }

    Command::new(env!("CARGO_BIN_EXE_lighthouse"))
        .arg("--datadir")
        .arg(dir)
        .args(["db", "--freezer-dir"])
        .arg(freezer)
        .args(["inspect", "--freezer", "--column", column.as_str()])
        .args(["--output", "values", "--output-dir"])
        .arg(dir)
        .output()
        .unwrap()
}

#[test]
fn inspect_values_exports_raw_bytes() {
    let dir = tempdir().unwrap();
    let output = inspect_values(dir.path());
    assert!(output.status.success(), "{output:?}");
    assert_eq!(fs::read(dir.path().join(FIRST_FILE)).unwrap(), [42; 32]);
    assert_eq!(fs::read(dir.path().join(SECOND_FILE)).unwrap(), [43; 32]);
}

fn assert_export_stops_on_error(dir: &Path) {
    let output = inspect_values(dir);
    assert!(!output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(FIRST_FILE),
        "{output:?}"
    );
    assert!(
        !String::from_utf8_lossy(&output.stdout).contains("Successfully saved"),
        "{output:?}"
    );
    assert!(!dir.join(SECOND_FILE).exists());
}

#[test]
fn inspect_values_reports_open_error() {
    let dir = tempdir().unwrap();
    fs::create_dir(dir.path().join(FIRST_FILE)).unwrap();
    assert_export_stops_on_error(dir.path());
}

#[cfg(target_os = "linux")]
#[test]
fn inspect_values_reports_write_error() {
    let dir = tempdir().unwrap();
    // /dev/full opens successfully but rejects writes with ENOSPC.
    std::os::unix::fs::symlink("/dev/full", dir.path().join(FIRST_FILE)).unwrap();
    assert_export_stops_on_error(dir.path());
}
