use std::io::Write as _;
use std::path::Path;

const UNFINISHED_RESTORE: &str = ".hearth-restore-unfinished";

pub(crate) fn begin(data_dir: &Path, realms: &[String]) -> std::io::Result<()> {
    let mut file = std::fs::File::create(data_dir.join(UNFINISHED_RESTORE))?;
    file.write_all(realms.join("\n").as_bytes())?;
    file.sync_all()?;
    std::fs::File::open(data_dir)?.sync_all()
}

pub(crate) fn is_there(data_dir: &Path) -> bool {
    data_dir.join(UNFINISHED_RESTORE).exists()
}

pub(crate) fn end(data_dir: &Path, visited: &[String]) -> std::io::Result<()> {
    let path = data_dir.join(UNFINISHED_RESTORE);
    let listed = match std::fs::read_to_string(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        listed => listed?,
    };
    let missing: Vec<&str> = listed
        .lines()
        .filter(|realm| !visited.iter().any(|visited| visited == realm))
        .collect();
    if !missing.is_empty() {
        tracing::warn!(
            realms = missing.join(", "),
            "an earlier restore into this data directory did not reach these realms; `hearth \
             serve` refuses the directory until they are restored too"
        );
        return Ok(());
    }
    std::fs::remove_file(&path)?;
    std::fs::File::open(data_dir)?.sync_all()
}

pub(crate) fn refuse_unfinished(data_dir: &Path) -> Result<(), String> {
    if !is_there(data_dir) {
        return Ok(());
    }
    Err(format!(
        "'{}' holds a `hearth backup restore` that did not finish, so realms of the backup can be \
         missing. Run the same restore again, or delete the directory and restore into a new one. \
         To start with the realms that are there, delete {UNFINISHED_RESTORE} from it",
        data_dir.display()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_marker_goes_when_every_listed_realm_was_restored() {
        let dir = tempfile::tempdir().expect("tempdir");
        let names = |names: &[&str]| -> Vec<String> {
            names.iter().map(|name| (*name).to_string()).collect()
        };
        refuse_unfinished(dir.path()).expect("nothing is unfinished");
        begin(dir.path(), &names(&["acme", "beta"])).expect("begin");

        end(dir.path(), &names(&["acme"])).expect("one realm");
        let refused = refuse_unfinished(dir.path()).expect_err("beta is missing");
        assert!(refused.contains("did not finish"), "{refused}");

        end(dir.path(), &names(&["beta", "acme"])).expect("both realms");
        refuse_unfinished(dir.path()).expect("the restore finished");
    }
}
