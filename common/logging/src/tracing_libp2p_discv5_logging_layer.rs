use chrono::Local;
use logroller::{LogRollerBuilder, Rotation, RotationSize};
use std::io::Write;
use std::path::PathBuf;
use tracing::Subscriber;
use tracing_appender::non_blocking::{NonBlocking, WorkerGuard};
use tracing_subscriber::{EnvFilter, Layer, layer::Context};

/// Directives applied to the `libp2p` and `discv5` log files when `RUST_LOG` is not set.
///
/// Targets are matched by prefix, so `libp2p` also covers `libp2p_gossipsub`.
const DEFAULT_LIBP2P_DISCV5_DIRECTIVES: &str = "debug,libp2p=info";

/// Builds the filter for the [`Libp2pDiscv5TracingLayer`].
///
/// By default `libp2p` logs at `INFO` and `discv5` at `DEBUG`. Setting `RUST_LOG` replaces these
/// defaults.
pub fn build_libp2p_discv5_filter() -> EnvFilter {
    libp2p_discv5_filter(std::env::var(EnvFilter::DEFAULT_ENV).ok())
}

fn libp2p_discv5_filter(env_directives: Option<String>) -> EnvFilter {
    let directives = env_directives
        .filter(|directives| !directives.is_empty())
        .unwrap_or_else(|| DEFAULT_LIBP2P_DISCV5_DIRECTIVES.to_string());
    EnvFilter::builder().parse_lossy(directives)
}

pub struct Libp2pDiscv5TracingLayer {
    pub libp2p_non_blocking_writer: NonBlocking,
    _libp2p_guard: WorkerGuard,
    pub discv5_non_blocking_writer: NonBlocking,
    _discv5_guard: WorkerGuard,
}

impl<S> Layer<S> for Libp2pDiscv5TracingLayer
where
    S: Subscriber,
{
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<S>) {
        let meta = event.metadata();
        let log_level = meta.level();
        let timestamp = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();

        let target = match meta.target().split_once("::") {
            Some((crate_name, _)) => crate_name,
            None => "unknown",
        };

        let mut writer = match target {
            "libp2p_gossipsub" => self.libp2p_non_blocking_writer.clone(),
            "discv5" => self.discv5_non_blocking_writer.clone(),
            _ => return,
        };

        let mut visitor = LogMessageExtractor {
            message: String::default(),
        };

        event.record(&mut visitor);
        let message = format!("{} {} {}\n", timestamp, log_level, visitor.message);

        if let Err(e) = writer.write_all(message.as_bytes()) {
            eprintln!("Failed to write log: {}", e);
        }
    }
}

struct LogMessageExtractor {
    message: String,
}

impl tracing_core::field::Visit for LogMessageExtractor {
    fn record_debug(&mut self, _: &tracing_core::Field, value: &dyn std::fmt::Debug) {
        self.message = format!("{} {:?}", self.message, value);
    }
}

pub fn create_libp2p_discv5_tracing_layer(
    base_tracing_log_path: Option<PathBuf>,
    max_log_size: u64,
    file_mode: u32,
) -> Option<Libp2pDiscv5TracingLayer> {
    if let Some(mut tracing_log_path) = base_tracing_log_path {
        // Ensure that `tracing_log_path` only contains directories.
        for p in tracing_log_path.clone().iter() {
            tracing_log_path = tracing_log_path.join(p);
            if let Ok(metadata) = tracing_log_path.metadata()
                && !metadata.is_dir()
            {
                tracing_log_path.pop();
                break;
            }
        }

        let libp2p_writer =
            LogRollerBuilder::new(tracing_log_path.clone(), PathBuf::from("libp2p.log"))
                .rotation(Rotation::SizeBased(RotationSize::MB(max_log_size)))
                .max_keep_files(1)
                .file_mode(file_mode);

        let discv5_writer =
            LogRollerBuilder::new(tracing_log_path.clone(), PathBuf::from("discv5.log"))
                .rotation(Rotation::SizeBased(RotationSize::MB(max_log_size)))
                .max_keep_files(1)
                .file_mode(file_mode);

        let libp2p_writer = match libp2p_writer.build() {
            Ok(writer) => writer,
            Err(e) => {
                eprintln!("Failed to initialize libp2p rolling file appender: {e}");
                std::process::exit(1);
            }
        };

        let discv5_writer = match discv5_writer.build() {
            Ok(writer) => writer,
            Err(e) => {
                eprintln!("Failed to initialize discv5 rolling file appender: {e}");
                std::process::exit(1);
            }
        };

        let (libp2p_non_blocking_writer, _libp2p_guard) = NonBlocking::new(libp2p_writer);
        let (discv5_non_blocking_writer, _discv5_guard) = NonBlocking::new(discv5_writer);

        Some(Libp2pDiscv5TracingLayer {
            libp2p_non_blocking_writer,
            _libp2p_guard,
            discv5_non_blocking_writer,
            _discv5_guard,
        })
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tracing::Level;
    use tracing_subscriber::layer::SubscriberExt;

    /// Records the target and level of every event that passes the filter.
    #[derive(Clone, Default)]
    struct RecordingLayer(Arc<Mutex<Vec<(&'static str, Level)>>>);

    impl<S: Subscriber> Layer<S> for RecordingLayer {
        fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<S>) {
            let meta = event.metadata();
            self.0.lock().unwrap().push((meta.target(), *meta.level()));
        }
    }

    fn logged_events(env_directives: Option<&str>) -> Vec<(&'static str, Level)> {
        let layer = RecordingLayer::default();
        let filter = libp2p_discv5_filter(env_directives.map(String::from));
        let subscriber = tracing_subscriber::registry().with(layer.clone().with_filter(filter));

        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!(target: "libp2p_gossipsub::behaviour", "libp2p debug");
            tracing::info!(target: "libp2p_gossipsub::behaviour", "libp2p info");
            tracing::debug!(target: "discv5::service", "discv5 debug");
        });

        layer.0.lock().unwrap().clone()
    }

    #[test]
    fn default_filter_logs_libp2p_at_info_and_discv5_at_debug() {
        let expected = vec![
            ("libp2p_gossipsub::behaviour", Level::INFO),
            ("discv5::service", Level::DEBUG),
        ];
        assert_eq!(logged_events(None), expected);
        assert_eq!(logged_events(Some("")), expected);
    }

    #[test]
    fn env_directives_replace_the_defaults() {
        assert_eq!(
            logged_events(Some("libp2p_gossipsub=debug")),
            vec![
                ("libp2p_gossipsub::behaviour", Level::DEBUG),
                ("libp2p_gossipsub::behaviour", Level::INFO),
            ]
        );
    }
}
