// Originally derived from https://github.com/istio/ztunnel (Apache 2.0 licensed)

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use ai_security_platform_runtime::ConfigSource;
use clap::{Args as ClapArgs, Parser, Subcommand};
use pprof_alloc::Allocator;

mod commands;

// Use the same compile-time fallback for allocation and startup configuration.
// The musl/aarch64 target keeps its existing mimalloc preference when available.
cfg_select! {
		all(feature = "jemalloc", target_os = "linux", not(all(target_env = "musl", target_arch = "aarch64"))) => {
				const DEFAULT_ALLOCATOR: Allocator = Allocator::Jemalloc;
		}
		all(feature = "mimalloc", target_os = "linux") => {
				const DEFAULT_ALLOCATOR: Allocator = Allocator::Mimalloc;
		}
		_ => {
				const DEFAULT_ALLOCATOR: Allocator = Allocator::System;
		}
}

#[global_allocator]
static GLOBAL: pprof_alloc::PprofAlloc = {
	let allocator = pprof_alloc::PprofAlloc::new().with_default(DEFAULT_ALLOCATOR);
	cfg_select! {
			all(feature = "jemalloc", target_os = "linux", not(all(target_env = "musl", target_arch = "aarch64"))) => {
					allocator.with_pprof().with_stats()
			}
			_ => { allocator }
	}
};

// Linux uses unprefixed_malloc_on_supported_platforms. jemalloc reads
// a const char * before main, then applies MALLOC_CONF from the environment.
#[cfg(all(feature = "jemalloc", target_os = "linux"))]
#[unsafe(export_name = "malloc_conf")]
pub static MALLOC_CONFIG: &u8 = {
	#[cfg(target_env = "musl")]
	let bytes = b"thp:never,background_thread:true,narenas:4,tcache_max:8192,dirty_decay_ms:250,muzzy_decay_ms:0\0";
	#[cfg(not(target_env = "musl"))]
	let bytes = b"thp:never,background_thread:true,narenas:4,tcache_max:8192,dirty_decay_ms:250,muzzy_decay_ms:0,prof:true\0";
	&bytes[0]
};

#[cfg(all(feature = "jemalloc", target_os = "linux"))]
fn report_jemalloc_options() -> anyhow::Result<()> {
	use tikv_jemalloc_ctl::{arenas, opt, raw};
	// SAFETY: jemalloc ctl.c specifies size_t for tcache_max and ssize_t
	// for both decay times. All names are static NUL-terminated ASCII.
	let (cache, dirty, muzzy) = unsafe {
		(
			raw::read::<usize>(b"opt.tcache_max\0")?,
			raw::read::<isize>(b"opt.dirty_decay_ms\0")?,
			raw::read::<isize>(b"opt.muzzy_decay_ms\0")?,
		)
	};
	eprintln!(
		"ASP_JEMALLOC {}",
		serde_json::json!({
			"arenas.narenas": arenas::narenas::read()?,
			"opt.narenas": opt::narenas::read()?,
			"opt.tcache_max": cache,
			"opt.dirty_decay_ms": dirty,
			"opt.muzzy_decay_ms": muzzy,
			"env_present": std::env::var_os("MALLOC_CONF").is_some(),
		})
	);
	Ok(())
}

#[derive(ClapArgs, Debug, Clone)]
pub(crate) struct ConfigArgs {
	/// Use config from bytes
	#[arg(short, long, value_name = "config")]
	pub(crate) config: Option<String>,

	/// Use config from file
	#[arg(short, long, value_name = "file")]
	pub(crate) file: Option<PathBuf>,
}

#[derive(ClapArgs, Debug)]
pub(crate) struct RunArgs {
	#[command(flatten)]
	pub(crate) config: ConfigArgs,

	#[arg(long, value_name = "validate-only")]
	pub(crate) validate_only: bool,

	/// Print a JSON deployment report without starting the gateway.
	#[arg(long, requires="validate_only", conflicts_with_all=["version_short","version_long","copy_self"])]
	pub(crate) security_report: bool,

	/// Fail validation when mandatory production controls cannot be confirmed.
	#[arg(long, requires="validate_only", value_parser=["production"], conflicts_with_all=["version_short","version_long","copy_self"])]
	pub(crate) security_baseline: Option<String>,

	/// Print version (as a simple version string)
	#[arg(short = 'V', value_name = "version")]
	pub(crate) version_short: bool,

	/// Print version (as JSON)
	#[arg(long = "version")]
	pub(crate) version_long: bool,

	/// Copy our own binary to a destination.
	#[arg(long = "copy-self", hide = true)]
	pub(crate) copy_self: Option<PathBuf>,
}

#[derive(ClapArgs, Debug)]
pub(crate) struct OneshotArgs {
	#[command(flatten)]
	pub(crate) config: ConfigArgs,

	/// Write agentgateway subprocess stdout/stderr to a file (use /dev/null to silence).
	#[arg(long = "output", value_name = "file")]
	pub(crate) agentgateway_output: Option<PathBuf>,

	/// Command to run after agentgateway is ready.
	#[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
	pub(crate) command: Vec<std::ffi::OsString>,
}

#[derive(ClapArgs, Debug)]
pub(crate) struct MigrateArgs {
	/// Use config from file
	#[arg(short, long, value_name = "file")]
	pub(crate) file: PathBuf,
}

#[derive(ClapArgs, Debug)]
pub(crate) struct ExportAuditArgs {
	/// Gateway YAML containing config.securityAudit. The Gateway must be stopped.
	#[arg(short, long)]
	pub(crate) file: PathBuf,
	/// New, absolute archive directory outside the source audit directory.
	#[arg(long)]
	pub(crate) output: PathBuf,
}

#[derive(Subcommand, Debug)]
enum Commands {
	/// Run agentgateway as a subprocess and exec a command when ready.
	#[cfg(target_os = "linux")]
	Oneshot(OneshotArgs),
	/// Migrate deprecated local config fields to frontendPolicies.
	Migrate(MigrateArgs),
	/// Offline validated copy of audit evidence; source retention and capacity are unchanged.
	ExportAudit(ExportAuditArgs),
	/// Offline import of paired Context/document JSONL journals into a NEW SQLite database.
	#[cfg(feature = "security-rag-sqlite")]
	ImportRagState(MigrateArgs),
}

#[derive(Parser, Debug)]
#[command(about, long_about = None)]
#[command(disable_version_flag = true)]
struct Cli {
	#[command(flatten)]
	run: RunArgs,

	#[command(subcommand)]
	command: Option<Commands>,
}

pub fn run() -> anyhow::Result<()> {
	pprof_alloc::configure_with_default(DEFAULT_ALLOCATOR)?;
	#[cfg(all(feature = "jemalloc", target_os = "linux"))]
	if std::env::var_os("ASP_JEMALLOC_DIAGNOSTICS").as_deref() == Some(OsStr::new("1")) {
		report_jemalloc_options()?;
	}
	let args = Cli::parse();
	match args.command {
		#[cfg(target_os = "linux")]
		Some(Commands::Oneshot(oneshot)) => commands::oneshot::execute(oneshot),
		Some(Commands::Migrate(migrate)) => commands::migrate::execute(migrate),
		Some(Commands::ExportAudit(args)) => commands::audit::export(args),
		#[cfg(feature = "security-rag-sqlite")]
		Some(Commands::ImportRagState(args)) => commands::migrate::import_rag_state(args),
		None => commands::run::execute(args.run),
	}
}

pub(crate) fn read_config_contents(
	config: &ConfigArgs,
) -> anyhow::Result<(String, Option<ConfigSource>)> {
	match (&config.config, &config.file) {
		(Some(_), Some(_)) => anyhow::bail!("only one of --config or --file"),
		(Some(config), None) => Ok((
			config.clone(),
			Some(ConfigSource::Static(config.clone().into())),
		)),
		(None, Some(file)) => {
			let file = if file == std::path::Path::new("-") {
				&PathBuf::from("/dev/stdin")
			} else {
				file
			};

			let contents = fs_err::read_to_string(file)?;
			let source = if is_read_once_path(file) {
				ConfigSource::Static(contents.clone().into())
			} else {
				ConfigSource::File(file.clone())
			};
			Ok((contents, Some(source)))
		},
		(None, None) => {
			let dir = default_config_dir()?;
			let file = dir.join("config.yaml");
			ensure_default_config_file(&file)?;
			let contents = fs_err::read_to_string(&file)?;
			Ok((contents, Some(ConfigSource::File(file))))
		},
	}
}

fn default_config_dir() -> anyhow::Result<PathBuf> {
	let config_dir = Path::new("/config");
	if existing_writable_dir(config_dir) {
		return Ok(config_dir.to_path_buf());
	}
	if config_dir.exists() {
		anyhow::bail!(
			"{} exists but is not writable; make it writable, pass --file, or pass --config",
			config_dir.display()
		);
	}
	if running_in_official_container() {
		anyhow::bail!(
			"{} is not mounted; mount a writable {}, pass --file, or pass --config",
			config_dir.display(),
			config_dir.display()
		);
	}
	let home = std::env::var_os("HOME")
		.map(PathBuf::from)
		.ok_or_else(|| anyhow::anyhow!("HOME is not set; pass --config or --file"))?;
	Ok(home.join(".config").join("ai-security-platform"))
}

fn running_in_official_container() -> bool {
	std::env::var_os("AGENTGATEWAY_ENV").as_deref() == Some(OsStr::new("container"))
}

fn ensure_default_config_file(path: &std::path::Path) -> anyhow::Result<()> {
	if path.exists() {
		return Ok(());
	}
	if let Some(parent) = path.parent() {
		fs_err::create_dir_all(parent)?;
	}
	fs_err::write(path, default_config_contents())?;
	Ok(())
}

fn default_config_contents() -> String {
	let admin = if running_in_official_container() {
		"  adminAddr: 0.0.0.0:15000\n"
	} else {
		""
	};
	format!(
		r#"# yaml-language-server: $schema=https://agentgateway.dev/schema/config
config:
{}
"#,
		admin,
	)
}

fn existing_writable_dir(path: &std::path::Path) -> bool {
	if !path.is_dir() {
		return false;
	}
	let probe = path.join(format!(
		".ai-security-platform-write-test-{}",
		std::process::id()
	));
	match fs_err::OpenOptions::new()
		.write(true)
		.create_new(true)
		.open(&probe)
	{
		Ok(_) => {
			let _ = fs_err::remove_file(probe);
			true
		},
		Err(_) => false,
	}
}

fn is_read_once_path(path: &std::path::Path) -> bool {
	path == std::path::Path::new("/dev/stdin")
		|| path.starts_with("/dev/fd")
		|| path.starts_with("/proc/self/fd")
}
