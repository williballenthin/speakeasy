//! Compare `pyutil` with the results of the Python standard library in `fixtures.json`, which `generate.py` writes.
use serde_json::{Value, json};
use speakeasy::{
    errors::Result,
    pyutil::{
        self,
        datetime::DateTime,
        fnmatch::fnmatch,
        json::{dumps, loads},
        ntpath,
        pathlib::PureWindowsPath,
        posixpath, shlex,
        urllib::{ParseResult, urljoin, urlparse, urlsplit},
    },
};

fn describe_url(url: ParseResult) -> Value {
    let port = match url.port() {
        Ok(port) => json!(port),
        Err(error) => json!(error.to_string()),
    };
    json!([
        url.scheme,
        url.netloc,
        url.path,
        url.params,
        url.query,
        url.fragment,
        url.username(),
        url.password(),
        url.hostname(),
        port,
        url.geturl(),
    ])
}

fn call(name: &str, args: &[Value]) -> Result<Value> {
    let text = |i: usize| args[i].as_str().unwrap();
    Ok(match name {
        "isabs" => json!(ntpath::isabs(text(0))),
        "join" => json!(ntpath::join(text(0), text(1))),
        "splitdrive" => json!(ntpath::splitdrive(text(0))),
        "splitroot" => json!(ntpath::splitroot(text(0))),
        "split" => json!(ntpath::split(text(0))),
        "splitext" => json!(ntpath::splitext(text(0))),
        "normpath" => json!(ntpath::normpath(text(0))),
        "posix_splitext" => json!(posixpath::splitext(text(0))),
        "windows_path" => {
            let path = PureWindowsPath::new(text(0));
            json!([path.to_string(), path.join(text(1)).to_string()])
        }
        "fnmatch" => json!(fnmatch(text(0), text(1))),
        "shlex" => json!(shlex::split(text(0))?),
        "urlparse" => describe_url(urlparse(text(0), "")?),
        "urlsplit" => describe_url(urlsplit(text(0), "")?),
        "urljoin" => json!(urljoin(text(0), text(1))?),
        "int" => match args[1].as_u64().unwrap() {
            0 => json!(pyutil::parse_int_with_prefix(text(0))?.to_string()),
            base => json!(pyutil::parse_int(text(0), base as u32)?.to_string()),
        },
        "float" => json!(pyutil::repr_float(pyutil::parse_float(text(0))?)),
        "repr_str" => json!(pyutil::repr_str(text(0))),
        "fromisoformat" => {
            let time = DateTime::fromisoformat(text(0))?;
            json!([time.get_unix_micros(), time.utc_offset])
        }
        "from_unix_micros" => {
            let t = DateTime::from_unix_micros(args[0].as_i64().unwrap())?;
            json!([
                t.year(),
                t.month(),
                t.day(),
                t.weekday(),
                t.hour(),
                t.minute(),
                t.second(),
                t.microsecond()
            ])
        }
        "strftime" => {
            let fields: Vec<u32> =
                args[0].as_array().unwrap().iter().map(|field| field.as_u64().unwrap() as u32).collect();
            let time = DateTime::new(
                [fields[0], fields[1], fields[2]],
                [fields[3], fields[4], fields[5]],
                fields[6],
            )?;
            json!(time.strftime(text(1)))
        }
        "json" => match loads(text(0)) {
            Ok(value) => json!([dumps(&value, None, false), dumps(&value, Some(4), true), value.to_string()]),
            Err(error) => return Err(speakeasy::errors::EmuError::Value(error.to_string())),
        },
        _ => panic!("no function {name}"),
    })
}

#[test]
fn the_functions_give_the_results_of_the_python_standard_library() {
    let cases: Vec<(String, Vec<Value>, Value)> =
        serde_json::from_str(include_str!("fixtures.json")).unwrap();
    let mut differences = Vec::new();
    for (name, args, expected) in &cases {
        let result = match call(name, args) {
            Ok(value) => json!({ "ok": value }),
            Err(error) => json!({ "error": error.to_string() }),
        };
        if result != *expected {
            differences.push(format!("{name}{args:?}\n  expected {expected}\n  actual   {result}"));
        }
    }
    assert!(differences.is_empty(), "{} of {}:\n{}", differences.len(), cases.len(), differences.join("\n"));
}
