// Copyright (c) 2026 Hakai Offensive Security.
// SPDX-License-Identifier: GPL-3.0-or-later

use std::ffi::{c_char, CStr, CString, OsStr, OsString};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::ptr;

use anyhow::{bail, ensure, Context, Result};
use llvm_sys::core::LLVMDisposeMessage;

use crate::workdir::WorkDir;

unsafe extern "C" {
    fn lyra_prepare_clang_plan(
        driver: *const c_char,
        args: *const *const c_char,
        count: usize,
        cl_env: *const c_char,
        cl_tail_env: *const c_char,
        private_diagnostics: *const c_char,
        response: *mut *mut c_char,
        original_diagnostics: *mut *mut c_char,
        error: *mut *mut c_char,
    ) -> bool;
}

/// Own every bridge message, including on UTF-8 conversion or filesystem errors.
#[derive(Default)]
struct Messages {
    response: *mut c_char,
    original: *mut c_char,
    error: *mut c_char,
}

impl Drop for Messages {
    fn drop(&mut self) {
        for message in [self.response, self.original, self.error] {
            if !message.is_null() {
                unsafe { LLVMDisposeMessage(message) };
            }
        }
    }
}

struct DiagnosticRedirect {
    private: String,
    original: String,
}

struct NormalizedPlan {
    _work: WorkDir,
    response_arg: OsString,
    initial_mode: Option<OsString>,
    diagnostics: Option<DiagnosticRedirect>,
}

/// The direct case owns no argument copies or temporary directory.
pub(crate) struct PreparedPlan {
    normalized: Option<NormalizedPlan>,
}

#[derive(Clone, Copy, Default)]
struct DriverEnvironment<'a> {
    cl: Option<&'a OsStr>,
    cl_tail: Option<&'a OsStr>,
    override_options: Option<&'a OsStr>,
}

pub(crate) fn prepare(driver: &Path, args: &[OsString], keep_temps: bool) -> Result<PreparedPlan> {
    let cl = std::env::var_os("CL");
    let cl_tail = std::env::var_os("_CL_");
    let override_options = std::env::var_os("CCC_OVERRIDE_OPTIONS");
    prepare_with_environment(
        driver,
        args,
        keep_temps,
        DriverEnvironment {
            cl: cl.as_deref(),
            cl_tail: cl_tail.as_deref(),
            override_options: override_options.as_deref(),
        },
    )
}

fn prepare_with_environment(
    driver: &Path,
    args: &[OsString],
    keep_temps: bool,
    environment: DriverEnvironment<'_>,
) -> Result<PreparedPlan> {
    ensure!(
        !environment.override_options.is_some_and(|value| !value.is_empty()),
        "CCC_OVERRIDE_OPTIONS is unsupported: hidden Clang argument rewrites cannot be planned safely"
    );
    // Clang determines its initial mode before expanding response files, even
    // when the raw mode token appears after -- or as another option's value.
    let initial_mode = args.iter().rev().find(|arg| {
        arg.to_str()
            .is_some_and(|arg| arg.starts_with("--driver-mode="))
    });
    let cl_mode = match initial_mode {
        Some(mode) => mode == "--driver-mode=cl",
        None => driver
            .file_name()
            .and_then(OsStr::to_str)
            .is_some_and(|name| {
                name.eq_ignore_ascii_case("clang-cl") || name.eq_ignore_ascii_case("clang-cl.exe")
            }),
    };
    let active_environment = cl_mode
        && [environment.cl, environment.cl_tail]
            .iter()
            .any(|value| value.is_some_and(|value| !value.is_empty()));
    // This is only a conservative trigger, not an option parser. The native
    // Clang option table decides whether a matching token is an option or value.
    let needs_expansion = args.iter().any(|arg| {
        arg.as_encoded_bytes().starts_with(b"@")
            || matches!(
                arg.to_str(),
                Some(
                    "--serialize-diagnostics"
                        | "-serialize-diagnostics"
                        | "-serialize-diagnostic-file"
                )
            )
    });
    if !active_environment && !needs_expansion {
        return Ok(PreparedPlan { normalized: None });
    }

    let driver = c_string(driver.as_os_str(), "Clang driver path")?;
    let arguments = args
        .iter()
        .map(|arg| c_string(arg, "Clang argument"))
        .collect::<Result<Vec<_>>>()?;
    let pointers: Vec<_> = arguments.iter().map(|arg| arg.as_ptr()).collect();
    let cl = environment
        .cl
        .filter(|_| cl_mode)
        .map(|value| c_string(value, "CL environment variable"))
        .transpose()?;
    let cl_tail = environment
        .cl_tail
        .filter(|_| cl_mode)
        .map(|value| c_string(value, "_CL_ environment variable"))
        .transpose()?;
    let work = WorkDir::create(&std::env::temp_dir(), keep_temps)?;
    let private_path = work.path().join("planning.dia");
    let private = c_string(private_path.as_os_str(), "private diagnostic path")?;
    let mut messages = Messages::default();
    let success = unsafe {
        lyra_prepare_clang_plan(
            driver.as_ptr(),
            pointers.as_ptr(),
            pointers.len(),
            cl.as_ref().map_or(ptr::null(), |value| value.as_ptr()),
            cl_tail.as_ref().map_or(ptr::null(), |value| value.as_ptr()),
            private.as_ptr(),
            &mut messages.response,
            &mut messages.original,
            &mut messages.error,
        )
    };
    if !success {
        ensure!(
            !messages.error.is_null(),
            "Clang argument preparation failed without a diagnostic"
        );
        let error = unsafe { CStr::from_ptr(messages.error) };
        bail!(
            "Clang argument preparation failed: {}",
            error.to_string_lossy()
        );
    }
    ensure!(
        !messages.response.is_null(),
        "Clang argument preparation returned no response"
    );
    let response = unsafe { CStr::from_ptr(messages.response) }
        .to_str()
        .context("normalized Clang response is not UTF-8")?;
    let diagnostics = if messages.original.is_null() {
        None
    } else {
        Some(DiagnosticRedirect {
            private: private.to_str()?.to_owned(),
            original: unsafe { CStr::from_ptr(messages.original) }
                .to_str()
                .context("requested Clang diagnostic path is not UTF-8")?
                .to_owned(),
        })
    };
    let response_path = work.path().join("planning.rsp");
    fs::write(&response_path, response).context("writing private Clang planning response")?;
    let mut response_arg = OsString::from("@");
    response_arg.push(response_path);
    Ok(PreparedPlan {
        normalized: Some(NormalizedPlan {
            _work: work,
            response_arg,
            initial_mode: initial_mode.cloned(),
            diagnostics,
        }),
    })
}

fn c_string(value: &OsStr, description: &str) -> Result<CString> {
    let value = value.to_str().with_context(|| {
        format!("{description} is not UTF-8; non-UTF-8 driver plans are unsupported")
    })?;
    CString::new(value).with_context(|| format!("{description} contains a NUL byte"))
}

impl PreparedPlan {
    /// The driver's original early diagnostic destination, for alias guards
    /// before any original-driver passthrough action.
    pub(crate) fn diagnostic_output(&self) -> Option<&Path> {
        self.normalized
            .as_ref()?
            .diagnostics
            .as_ref()
            .map(|diagnostics| Path::new(&diagnostics.original))
    }

    pub(crate) fn command(&self, driver: &Path, original: &[OsString], planning: bool) -> Command {
        let mut command = Command::new(driver);
        if planning {
            // Never append this after -- or clang-cl's /link tail.
            command.arg("-###");
            if let Some(normalized) = &self.normalized {
                if let Some(mode) = &normalized.initial_mode {
                    command.arg(mode);
                }
                command
                    .arg("--rsp-quoting=posix")
                    .arg(&normalized.response_arg);
                command.env_remove("CL").env_remove("_CL_");
                return command;
            }
        }
        // Actual passthrough actions retain their requested diagnostics and
        // original environment; only planning may use the redirected response.
        command.args(original);
        command
    }

    pub(crate) fn restore(&self, jobs: &mut [Vec<String>]) -> Result<()> {
        let Some(diagnostics) = self
            .normalized
            .as_ref()
            .and_then(|plan| plan.diagnostics.as_ref())
        else {
            return Ok(());
        };
        // Validate every frontend before changing any job. An explicit cc1
        // override remains authoritative; the parent validates that destination.
        // Non-frontend actions and probes need not have a diagnostic marker.
        for job in jobs
            .iter()
            .filter(|job| job.iter().any(|arg| arg == "-cc1"))
        {
            ensure!(
                job.windows(2).any(|pair| pair[0] == "-serialize-diagnostic-file"),
                "Clang frontend plan is missing its serialized-diagnostics option; refusing to lose the requested diagnostics"
            );
        }
        for job in jobs
            .iter_mut()
            .filter(|job| job.iter().any(|arg| arg == "-cc1"))
        {
            let mut index = 0;
            while index + 1 < job.len() {
                if job[index] == "-serialize-diagnostic-file" {
                    if job[index + 1] == diagnostics.private {
                        job[index + 1].clone_from(&diagnostics.original);
                    }
                    index += 2;
                } else {
                    index += 1;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }

    fn controlled(
        driver: &str,
        args: &[OsString],
        cl: Option<&str>,
        tail: Option<&str>,
    ) -> Result<PreparedPlan> {
        prepare_with_environment(
            Path::new(driver),
            args,
            false,
            DriverEnvironment {
                cl: cl.map(OsStr::new),
                cl_tail: tail.map(OsStr::new),
                override_options: None,
            },
        )
    }

    fn requested(plan: &PreparedPlan) -> Option<&str> {
        plan.normalized
            .as_ref()?
            .diagnostics
            .as_ref()
            .map(|value| value.original.as_str())
    }

    fn response_arg(path: &Path) -> OsString {
        let mut arg = OsString::from("@");
        arg.push(path);
        arg
    }

    fn from_response(driver: &str, content: &str, flags: &[&str]) -> PreparedPlan {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let path = work.path().join("input arguments.rsp");
        fs::write(&path, content).unwrap();
        let mut args = argv(flags);
        args.push(response_arg(&path));
        controlled(driver, &args, None, None).unwrap()
    }

    #[test]
    fn safe_arguments_keep_direct_path_and_option_terminator() {
        let args = argv(&["-c", "-DNAME=--serialize-diagnostics", "--", "input.c"]);
        let plan = controlled(
            "clang",
            &args,
            Some("--serialize-diagnostics ignored"),
            None,
        )
        .unwrap();
        assert!(plan.normalized.is_none());
        let command = plan.command(Path::new("clang"), &args, true);
        let expected = std::iter::once(OsStr::new("-###"))
            .chain(args.iter().map(OsString::as_os_str))
            .collect::<Vec<_>>();
        assert_eq!(command.get_args().collect::<Vec<_>>(), expected);
        assert_eq!(command.get_envs().count(), 0);
    }

    #[test]
    fn option_values_and_filenames_are_not_diagnostic_options() {
        for args in [
            argv(&["-D", "--serialize-diagnostics", "input.c"]),
            argv(&["-o", "--serialize-diagnostics", "input.c"]),
            argv(&["-Xclang", "-serialize-diagnostic-file", "input.c"]),
            argv(&["--", "--serialize-diagnostics", "name.dia"]),
            argv(&["-include", "-serialize-diagnostic-file", "input.c"]),
        ] {
            let plan = controlled("clang", &args, None, None).unwrap();
            assert_eq!(requested(&plan), None, "{args:?}");
        }
    }

    #[test]
    fn diagnostic_values_can_themselves_look_like_options() {
        for option in [
            "--serialize-diagnostics",
            "-serialize-diagnostics",
            "-serialize-diagnostic-file",
        ] {
            let args = argv(&[option, "--serialize-diagnostics", "input.c"]);
            let plan = controlled("clang", &args, None, None).unwrap();
            assert_eq!(requested(&plan), Some("--serialize-diagnostics"));
        }
    }

    #[test]
    fn empty_last_diagnostic_value_disables_serialization() {
        let args = argv(&[
            "--serialize-diagnostics",
            "earlier.dia",
            "--serialize-diagnostics",
            "",
        ]);
        let plan = controlled("clang", &args, None, None).unwrap();
        assert_eq!(plan.diagnostic_output(), None);
        let mut jobs = vec![vec![
            "clang".to_owned(),
            "-cc1".to_owned(),
            "input.c".to_owned(),
        ]];
        plan.restore(&mut jobs).unwrap();
        let command = plan.command(Path::new("clang"), &args, true);
        let normalized = command.get_args().map(OsStr::to_owned).collect::<Vec<_>>();
        let replay = controlled("clang", &normalized, None, None).unwrap();
        assert_eq!(replay.diagnostic_output(), None);
    }

    #[test]
    fn redirected_diagnostics_and_response_share_owned_private_lifetime() {
        let plan = controlled(
            "clang",
            &argv(&["--serialize-diagnostics", "requested.dia"]),
            None,
            None,
        )
        .unwrap();
        let normalized = plan.normalized.as_ref().unwrap();
        let directory = normalized._work.path().to_owned();
        let diagnostics = Path::new(&normalized.diagnostics.as_ref().unwrap().private);
        assert_eq!(diagnostics.parent(), Some(directory.as_path()));
        assert!(directory.join("planning.rsp").is_file());
        drop(plan);
        assert!(!directory.exists());
    }

    #[test]
    fn last_actual_diagnostic_option_wins_without_touching_requested_files() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let source = work.path().join("source.c");
        fs::write(&source, "int preserved;\n").unwrap();
        let args = vec![
            OsString::from("--serialize-diagnostics"),
            OsString::from("earlier.dia"),
            OsString::from("-serialize-diagnostic-file"),
            source.clone().into_os_string(),
            OsString::from("-o"),
            OsString::from("--serialize-diagnostics"),
        ];
        let plan = controlled("clang", &args, None, None).unwrap();
        assert_eq!(requested(&plan), source.to_str());
        assert_eq!(fs::read_to_string(source).unwrap(), "int preserved;\n");
        let normalized = plan.normalized.as_ref().unwrap();
        assert!(!Path::new(&normalized.diagnostics.as_ref().unwrap().private).exists());
    }

    #[test]
    fn posix_grammar_preserves_unicode_quotes_spaces_and_backslashes() {
        let plan = from_response(
            "clang",
            r#"--serialize-diagnostics "déjà a'b\"c\\tail.dia""#,
            &[],
        );
        assert_eq!(requested(&plan), Some("déjà a'b\"c\\tail.dia"));
        // Read the emitted response through the real LLVM tokenizer again.
        let command = plan.command(Path::new("clang"), &[], true);
        let args = command.get_args().map(OsStr::to_owned).collect::<Vec<_>>();
        let replay = controlled("clang", &args, None, None).unwrap();
        assert_eq!(
            requested(&replay),
            Some(
                plan.normalized
                    .as_ref()
                    .unwrap()
                    .diagnostics
                    .as_ref()
                    .unwrap()
                    .private
                    .as_str()
            )
        );
    }

    #[test]
    fn windows_grammar_and_explicit_posix_override_are_distinct() {
        let windows = from_response(
            "clang-cl",
            r#"--serialize-diagnostics "C:\診断 folder\result.dia""#,
            &[],
        );
        assert_eq!(requested(&windows), Some("C:\\診断 folder\\result.dia"));
        let escaped = from_response(
            "clang-cl",
            r#"--serialize-diagnostics "C:\folder \"quoted\"\\""#,
            &[],
        );
        assert_eq!(requested(&escaped), Some("C:\\folder \"quoted\"\\"));
        let posix = from_response(
            "clang-cl",
            "--serialize-diagnostics 'diagnostic with spaces.dia'",
            &["--rsp-quoting=posix"],
        );
        assert_eq!(requested(&posix), Some("diagnostic with spaces.dia"));
        let forced_windows = from_response(
            "clang",
            r#"--serialize-diagnostics "C:\folder\result.dia""#,
            &["--rsp-quoting=windows"],
        );
        assert_eq!(requested(&forced_windows), Some("C:\\folder\\result.dia"));
    }

    #[test]
    fn initial_mode_survives_normalization_and_last_raw_mode_wins() {
        let args = argv(&["--driver-mode=gcc", "--driver-mode=cl", "/c", "input.c"]);
        let plan = controlled(
            "clang",
            &args,
            Some("--serialize-diagnostics env.dia"),
            None,
        )
        .unwrap();
        assert_eq!(requested(&plan), Some("env.dia"));
        let command = plan.command(Path::new("clang"), &args, true);
        let actual = command.get_args().collect::<Vec<_>>();
        assert_eq!(
            &actual[..3],
            &[
                OsStr::new("-###"),
                OsStr::new("--driver-mode=cl"),
                OsStr::new("--rsp-quoting=posix")
            ]
        );
        let args = argv(&["--driver-mode=cl", "--driver-mode=gcc", "input.c"]);
        let plan = controlled(
            "clang-cl.exe",
            &args,
            Some("--serialize-diagnostics ignored.dia"),
            None,
        )
        .unwrap();
        assert!(plan.normalized.is_none());
    }

    #[test]
    fn environment_prepend_append_and_first_hash_conversion_match_clang() {
        let args = argv(&["--serialize-diagnostics", "command.dia", "input.c"]);
        let head = Some("--serialize-diagnostics head.dia");
        let plan = controlled("clang-cl", &args, head, None).unwrap();
        assert_eq!(requested(&plan), Some("command.dia"));
        let plan = controlled(
            "clang-cl",
            &args,
            head,
            Some("--serialize-diagnostics \"tail#first#second file.dia\""),
        )
        .unwrap();
        assert_eq!(requested(&plan), Some("tail=first#second file.dia"));
        let command = plan.command(Path::new("clang-cl"), &args, true);
        assert_eq!(
            command.get_envs().collect::<Vec<_>>(),
            vec![(OsStr::new("CL"), None), (OsStr::new("_CL_"), None)]
        );
        let execute = plan.command(Path::new("clang-cl"), &args, false);
        assert_eq!(
            execute.get_args().collect::<Vec<_>>(),
            args.iter().map(OsString::as_os_str).collect::<Vec<_>>()
        );
        assert_eq!(execute.get_envs().count(), 0);
    }

    #[test]
    fn environment_response_tokens_fail_closed_without_reexpansion() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let path = work.path().join("environment.rsp");
        fs::write(&path, "--serialize-diagnostics unintended.dia").unwrap();
        for path in [path, work.path().join("absent.rsp")] {
            let environment = format!("@\"{}\"", path.display());
            for (head, tail) in [
                (Some(environment.as_str()), None),
                (None, Some(environment.as_str())),
            ] {
                let error = controlled("clang-cl", &argv(&["input.c"]), head, tail)
                    .err()
                    .unwrap();
                assert!(error.to_string().contains("environment"));
            }
        }
    }

    #[test]
    fn response_line_endings_end_cl_link_tails() {
        let plan = from_response(
            "clang-cl",
            "/link --serialize-diagnostics ignored.dia\n--serialize-diagnostics requested.dia\n",
            &[],
        );
        assert_eq!(requested(&plan), Some("requested.dia"));
        let command = plan.command(Path::new("clang-cl"), &[], true);
        let args = command.get_args().map(OsStr::to_owned).collect::<Vec<_>>();
        let replay = controlled("clang-cl", &args, None, None).unwrap();
        assert_eq!(
            requested(&replay),
            Some(
                plan.normalized
                    .as_ref()
                    .unwrap()
                    .diagnostics
                    .as_ref()
                    .unwrap()
                    .private
                    .as_str()
            )
        );
    }

    #[test]
    fn response_cycles_report_errors() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let path = work.path().join("cycle.rsp");
        // GNU backslash quoting also works for temporary paths containing spaces.
        let quoted = path
            .to_str()
            .unwrap()
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        fs::write(&path, format!("@\"{quoted}\"\n")).unwrap();
        assert!(controlled("clang", &[response_arg(&path)], None, None).is_err());
    }

    #[test]
    fn missing_response_remains_an_input_as_in_llvm() {
        let work = WorkDir::create(&std::env::temp_dir(), false).unwrap();
        let missing = work.path().join("absent.rsp");
        let plan = controlled("clang", &[response_arg(&missing)], None, None).unwrap();
        assert_eq!(requested(&plan), None);
        assert!(!missing.exists());
    }

    #[test]
    fn hidden_rewrites_are_rejected_even_on_the_direct_path() {
        let error = prepare_with_environment(
            Path::new("clang"),
            &argv(&["input.c"]),
            false,
            DriverEnvironment {
                override_options: Some(OsStr::new("^--serialize-diagnostics")),
                ..DriverEnvironment::default()
            },
        )
        .err()
        .unwrap();
        assert!(error.to_string().contains("CCC_OVERRIDE_OPTIONS"));
    }

    #[test]
    fn ffi_boundaries_reject_nuls_and_non_utf8_without_touching_inputs() {
        assert!(controlled(
            "clang",
            &argv(&["--serialize-diagnostics", "bad\0path"]),
            None,
            None
        )
        .is_err());
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let args = vec![
                OsString::from("--serialize-diagnostics"),
                OsString::from_vec(vec![0xff]),
            ];
            assert!(controlled("clang", &args, None, None).is_err());
        }
    }

    fn frontend(diagnostics: &str) -> Vec<String> {
        [
            "clang",
            "-cc1",
            "-serialize-diagnostic-file",
            diagnostics,
            "input.c",
        ]
        .iter()
        .map(|value| (*value).to_owned())
        .collect()
    }

    #[test]
    fn restore_changes_only_private_frontend_diagnostic_values() {
        let plan = controlled(
            "clang",
            &argv(&["--serialize-diagnostics", "requested.dia"]),
            None,
            None,
        )
        .unwrap();
        let private = &plan
            .normalized
            .as_ref()
            .unwrap()
            .diagnostics
            .as_ref()
            .unwrap()
            .private;
        let mut job = frontend(private);
        job.extend([
            "-o".to_owned(),
            private.clone(),
            "-serialize-diagnostic-file".to_owned(),
            "other.dia".to_owned(),
        ]);
        let linker = vec![
            "ld".to_owned(),
            "-serialize-diagnostic-file".to_owned(),
            private.clone(),
        ];
        let mut jobs = vec![job, frontend(private), linker.clone()];
        plan.restore(&mut jobs).unwrap();
        assert_eq!(jobs[0][3], "requested.dia");
        assert_eq!(jobs[0][6], *private);
        assert_eq!(jobs[0][8], "other.dia");
        assert_eq!(jobs[1][3], "requested.dia");
        assert_eq!(jobs[2], linker);
        assert_eq!(plan.diagnostic_output(), Some(Path::new("requested.dia")));
    }

    #[test]
    fn explicit_frontend_diagnostic_override_remains_authoritative() {
        let plan = controlled(
            "clang",
            &argv(&["--serialize-diagnostics", "requested.dia"]),
            None,
            None,
        )
        .unwrap();
        let mut jobs = vec![frontend("explicit-override.dia")];
        plan.restore(&mut jobs).unwrap();
        assert_eq!(jobs[0][3], "explicit-override.dia");
    }

    #[test]
    fn missing_markers_fail_before_any_job_is_changed() {
        let plan = controlled(
            "clang",
            &argv(&["--serialize-diagnostics", "requested.dia"]),
            None,
            None,
        )
        .unwrap();
        let private = &plan
            .normalized
            .as_ref()
            .unwrap()
            .diagnostics
            .as_ref()
            .unwrap()
            .private;
        let missing = vec!["clang".to_owned(), "-cc1".to_owned(), "input.c".to_owned()];
        let mut jobs = vec![frontend(private), missing];
        let original = jobs.clone();
        assert!(plan.restore(&mut jobs).is_err());
        assert_eq!(jobs, original);
        assert!(plan.restore(&mut []).is_ok());
        let mut linker = vec![vec!["ld".to_owned(), "input.o".to_owned()]];
        plan.restore(&mut linker).unwrap();
    }
}
