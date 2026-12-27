//! Virtual jobs: information about the SGBD in the form of job results (`ExecuteVJob`).

use crate::dotnet::{char_upper, eq_ignore_case, upper};
use crate::error::{Error, Result};
use crate::format::{ResultData, ResultType};
use crate::program::Loaded;
use crate::results::ResultSet;
use std::collections::HashSet;

const NAMES: [&str; 7] = [
    "_JOBS",
    "_JOBCOMMENTS",
    "_ARGUMENTS",
    "_RESULTS",
    "_VERSIONINFO",
    "_TABLES",
    "_TABLE",
];

pub(crate) fn find(name: &str) -> Option<&'static str> {
    NAMES.into_iter().find(|v| eq_ignore_case(v, name))
}

/// Appends the results to `out`, which may contain some even if the job fails.
pub(crate) fn run(
    sgbd: &mut Loaded,
    name: &str,
    arg: Option<&str>,
    out: &mut Vec<ResultSet>,
) -> Result<()> {
    match name {
        "_JOBS" => {
            let all = arg.is_some_and(|a| eq_ignore_case(a, "ALL"));
            let mut seen = HashSet::new();
            for j in &sgbd.jobs.list {
                let key = upper(&j.name);
                if j.base.is_none() || (all && !seen.contains(&key)) {
                    out.push(single(ResultData::str("JOBNAME", j.name.clone())));
                    if !seen.insert(key.clone()) {
                        let m =
                            format!("An item with the same key has already been added. Key: {key}");
                        return Err(Error::msg(m));
                    }
                }
            }
        }
        "_JOBCOMMENTS" => {
            let mut set = ResultSet::new();
            let mut n = 0;
            for (k, v) in description(sgbd, arg)? {
                if eq_ignore_case(k, "JOBCOMMENT") {
                    add_numbered(&mut set, k, &mut n, v);
                }
            }
            if !set.is_empty() {
                out.push(set);
            }
        }
        "_ARGUMENTS" => group(description(sgbd, arg)?, "ARG", out),
        "_RESULTS" => group(description(sgbd, arg)?, "RESULT", out),
        "_VERSIONINFO" => {
            // an unreadable description comes first
            sgbd.descriptions()?;
            let v = &sgbd.version;
            let bip = format!(
                "{}.{}.{}",
                v.bip >> 16 & 0xFF,
                v.bip >> 8 & 0xFF,
                v.bip & 0xFF
            );
            let mut set = ResultSet::new();
            for r in [
                ResultData::str("BIP_VERSION", bip),
                ResultData::str("AUTHOR", v.author.clone()),
                ResultData::str("REVISION", v.revision.clone()),
                ResultData::str("FROM", v.from.clone()),
                ResultData::int(ResultType::L, "PACKAGE", v.package),
            ] {
                set.insert(r.name.clone(), r);
            }
            let (mut comments, mut uses) = (0, 0);
            for (k, v) in entries(&sgbd.descriptions()?.global) {
                if eq_ignore_case(k, "ECUCOMMENT") {
                    add_numbered(&mut set, k, &mut comments, v);
                } else if eq_ignore_case(k, "USES") {
                    add_numbered(&mut set, k, &mut uses, v);
                } else {
                    set.entry(k.to_string())
                        .or_insert_with(|| ResultData::str(k, v));
                }
            }
            out.push(set);
        }
        "_TABLES" => {
            let tables = sgbd.tables.tables.iter();
            out.extend(tables.map(|t| single(ResultData::str("TABLE", t.name.clone()))));
        }
        _ => {
            let Some(table) = arg else { return Ok(()) };
            for row in sgbd.table_lines(table)?.unwrap_or_default() {
                let set: ResultSet = (0..)
                    .zip(row)
                    .map(|(i, v): (u32, _)| {
                        let name = format!("COLUMN{i}");
                        (name.clone(), ResultData::str(&name, v))
                    })
                    .collect();
                if !set.is_empty() {
                    out.push(set);
                }
            }
        }
    }
    Ok(())
}

/// `<key>:<value>` lines
fn entries(lines: &[String]) -> impl Iterator<Item = (&str, &str)> {
    lines.iter().filter_map(|l| l.split_once(':'))
}

/// Lines about a job
fn description<'a>(
    sgbd: &'a mut Loaded,
    job: Option<&str>,
) -> Result<impl Iterator<Item = (&'a str, &'a str)>> {
    let lines = match job {
        None => None,
        Some(job) => {
            let key: String = job.chars().map(char_upper).collect();
            sgbd.descriptions()?.jobs.get(&key)
        }
    };
    Ok(entries(lines.map_or(&[], Vec::as_slice)))
}

/// `_ARGUMENTS` and `_RESULTS`: one set per `ARG:`/`RESULT:` line
fn group<'a>(
    lines: impl Iterator<Item = (&'a str, &'a str)>,
    kind: &str,
    out: &mut Vec<ResultSet>,
) {
    let mut current: Option<ResultSet> = None;
    let mut n = 0;
    for (k, v) in lines {
        if eq_ignore_case(k, kind) {
            out.extend(current.take());
            current = Some(ResultSet::new());
            n = 0;
        }
        let Some(set) = &mut current else { continue };
        if eq_ignore_case(k, kind) || eq_ignore_case(k, &format!("{kind}TYPE")) {
            set.entry(k.to_string())
                .or_insert_with(|| ResultData::str(k, v));
        } else if eq_ignore_case(k, &format!("{kind}COMMENT")) {
            add_numbered(set, k, &mut n, v);
        }
    }
    out.extend(current);
}

fn single(r: ResultData) -> ResultSet {
    ResultSet::from([(r.name.clone(), r)])
}

/// Adds `<key><n>` if it does not exist and increments `n`.
fn add_numbered(set: &mut ResultSet, key: &str, n: &mut u32, value: &str) {
    let k = format!("{key}{n}");
    *n += 1;
    let r = ResultData::str(&k, value);
    set.entry(k).or_insert(r);
}
