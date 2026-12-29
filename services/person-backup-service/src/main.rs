//! Binary entry point for the independent Person Backup Service.

use std::process::ExitCode;

use person_backup_service::PersonBackupConfig;

#[tokio::main]
async fn main() -> ExitCode {
    let mut arguments = std::env::args().skip(1);
    let Some(action) = arguments.next() else {
        eprintln!("usage: person-backup-service --config <path>");
        return ExitCode::from(2);
    };
    let config_path = if action == "--config" {
        match arguments.next() {
            Some(path) => path,
            None => {
                eprintln!("usage: person-backup-service --config <path>");
                return ExitCode::from(2);
            }
        }
    } else {
        eprintln!("usage: person-backup-service --config <path>");
        return ExitCode::from(2);
    };
    let text = match std::fs::read_to_string(&config_path) {
        Ok(text) => text,
        Err(error) => {
            eprintln!("cannot read config {config_path}: {error}");
            return ExitCode::from(2);
        }
    };
    let config = match PersonBackupConfig::from_toml(&text) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
    };
    if let Err(error) = config.validate() {
        eprintln!("invalid configuration: {error}");
        return ExitCode::from(2);
    }
    if !config.service.enabled {
        eprintln!("person-backup-service is disabled (service.enabled=false, the default)");
        return ExitCode::from(2);
    }
    match person_backup_service::serve(config).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("person-backup-service: {error}");
            ExitCode::from(1)
        }
    }
}
