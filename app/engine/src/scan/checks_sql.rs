// Split from scan.rs (L5, issue #35). Bodies unchanged; visibility promoted
// to pub where siblings across the split need access.

use super::*;

/// burp.Ze2s.Zn: SQL error signatures per database, decoded at runtime from
/// Burp's own class. Index 0 is the generic `SQLException`.
/// SQLite and the entries after it are WebProbe's own: a site on SQLite, or one
/// whose driver words the message itself, was taken for one without a database.
pub const SQL_ERRORS: [(&str, &[&str]); 10] = [
    ("Generic", &["SQLException"]),
    (
        "Microsoft SQL Server",
        &[
            "Incorrect syntax near",
            "Unclosed quotation mark",
            ", which was not supplied",
            "Invalid object name",
            "Microsoft OLE DB Provider",
            "ODBC SQL Server Driver",
            "Column name or number of supplied values does not match table definition",
            "Cannot find column",
            "SqlException",
        ],
    ),
    (
        "Oracle",
        &[
            "ODBC driver for Oracle",
            "quoted string not properly terminated",
            "missing right parenthesis",
            "PLS-0",
            "ORA-0",
            "ORA-1",
            "ORA-2",
            "ORA-3",
            "ORA-4",
        ],
    ),
    (
        "MySQL",
        &[
            "You have an error in your SQL syntax",
            "Incorrect column name",
            "Can't find record in",
            "Unknown table",
            "Incorrect column specifier for column",
            "Column count doesn't match value count at row",
            "supplied argument is not a valid MySQL result",
            "MDB2 Error: syntax error",
        ],
    ),
    (
        "PostgreSQL",
        &[
            "unterminated quoted identifier",
            "unterminated quoted string",
            "unterminated string literal",
            "Query failed: ERROR: syntax error",
            "PostgreSQL",
            "org.postgresql.util.PSQLException",
            "PG::SyntaxError",
            "psycopg2.errors.",
            "syntax error at or near",
        ],
    ),
    (
        "Microsoft Access",
        &[
            "ODBC Microsoft Access Driver",
            "Syntax error in string in query expression",
        ],
    ),
    (
        "IBM DB2",
        &[
            "CLI Driver",
            "does not have an ending string delimiter",
            "Expected tokens may include:  ",
            "Escape syntax error.  See attached Throwable for details.",
        ],
    ),
    ("ColdFusion", &["Dynamic Page Generation Error"]),
    (
        "SQLite",
        &[
            "SQLITE_ERROR",
            "sqlite3.OperationalError",
            "SQLiteException",
            "SqliteException",
            "SQLite error",
            "unrecognized token: ",
        ],
    ),
    (
        "Database driver",
        &[
            "SQLSTATE[",
            "SequelizeDatabaseError",
            "MySqlException",
            "MySQLSyntaxErrorException",
            "ER_PARSE_ERROR",
            "ActiveRecord::StatementInvalid",
        ],
    ),
];

/// The first database error signature in `body` that the baseline lacks.
pub fn sql_error_in(body: &str, baseline: &str) -> Option<(usize, &'static str)> {
    for (i, (_, sigs)) in SQL_ERRORS.iter().enumerate() {
        if let Some(sig) = sigs
            .iter()
            .find(|s| body.contains(**s) && !baseline.contains(**s))
        {
            return Some((i, sig));
        }
    }
    None
}

pub struct SqlErrorHit {
    pub database: &'static str,
    pub payload: String,
    pub confirmed: bool,
    /// What was added to the value, and what made the error go away again, as
    /// a sentence of the finding begins.
    pub said: [&'static str; 2],
}

impl SqlErrorHit {
    /// The sentence about the balanced value; only a confirmed hit saw it come
    /// back clean.
    pub fn gone(&self) -> String {
        if self.confirmed {
            format!(
                " {} then submitted and the error message disappeared.",
                self.said[1]
            )
        } else {
            String::new()
        }
    }
}

/// Characters that unbalance an SQL string, for one to four of them.
struct Quotes {
    added: [&'static str; 4],
    said: [&'static str; 2],
    /// WebProbe's own series: the error must be a database's and must go away
    /// with the balanced value.
    own: bool,
}

const SINGLE: Quotes = Quotes {
    added: ["'", "''", "'''", "''''"],
    said: ["A single quote was", "Two single quotes were"],
    own: false,
};
const ESCAPED: Quotes = Quotes {
    added: [r"\'", r"\\'", r"\\\'", r"\\\\'"],
    said: ["A single quote was", "Two single quotes were"],
    own: false,
};
/// One quote goes unnoticed in a statement that takes the value twice, as in
/// `a LIKE '%x%' OR b LIKE '%x%'`: the second one closes the string the first
/// one opened, and `%` between them is an operator. A bracket after the quote
/// is never valid there, and is plain text inside a balanced string.
const BRACKET: Quotes = Quotes {
    added: ["'(", "''(", "'''(", "''''("],
    said: [
        "A single quote and an opening bracket were",
        "Two single quotes and the bracket were",
    ],
    own: true,
};
/// MySQL and SQLite take a string in double quotes too.
const DOUBLE: Quotes = Quotes {
    added: ["\"", "\"\"", "\"\"\"", "\"\"\"\""],
    said: ["A double quote was", "Two double quotes were"],
    own: true,
};

/// burp.Zppj.ZE with the quote series decoded through Burp's own string
/// decoder (Zppj.a): one to four single quotes, and at THOROUGH
/// (MYSQL_SPECIFIC) the backslash-escaped quotes `\'` `\\'` `\\\'` `\\\\'`.
/// Payloads are appended to the value. A database-specific error on the
/// first probe reports (confirmed when the balanced second probe is clean);
/// the generic SQLException needs the full alternation error, clean, error,
/// clean. Mapping Burp's issue flags 16/8 to specific/generic is inferred.
///
/// Two series of WebProbe's own follow when these say nothing, see [`BRACKET`]
/// and [`DOUBLE`].
pub fn run_sql_error_check<F: FnMut(&str) -> Option<String>>(
    value: &str,
    baseline: &str,
    speed: ScanSpeed,
    mut send: F,
) -> Option<SqlErrorHit> {
    let (base_status, base_body) = split_resp(baseline);
    let mut series = vec![SINGLE];
    if speed >= ScanSpeed::Thorough {
        series.push(ESCAPED);
    }
    if speed >= ScanSpeed::Normal {
        series.extend([BRACKET, DOUBLE]);
    }
    for Quotes { added, said, own } in series {
        // (database index, signature), database usize::MAX = Burp's "general
        // error" (burp.Zbpt via Zxp6, issue flag 8 -> description flag 64).
        let mut probe = |suffix: &str| {
            send(&format!("{value}{suffix}")).and_then(|raw| {
                let (st, body) = split_resp(&raw);
                // The value as it was keeps counting: its error ends a finding.
                if !suffix.is_empty() && table_missing(body, base_body) {
                    return None;
                }
                sql_error_in(body, base_body).or_else(|| {
                    generic_error_in(st, body, base_status, base_body)
                        .filter(|_| !own)
                        .map(|w| (usize::MAX, w))
                })
            })
        };
        let Some(found) = probe(added[0]) else {
            continue;
        };
        let db = found.0;
        let second_clean = probe(added[1]).is_none();
        if own && !second_clean {
            continue;
        }
        let hit = |confirmed| SqlErrorHit {
            database: if db == usize::MAX {
                "General"
            } else {
                SQL_ERRORS[db].0
            },
            payload: format!("{value}{}", added[0]),
            confirmed,
            said,
        };
        let reported = if db != 0 && db != usize::MAX {
            Some(hit(second_clean))
        } else {
            (second_clean && probe(added[2]).is_some() && probe(added[3]).is_none())
                .then(|| hit(true))
        };
        // The quote must bring the error again and the value as it was must
        // not: a page whose errors come and go by themselves proves nothing.
        let mut again = || probe("").is_none() && probe(added[0]) == Some(found);
        // Nothing but the time tells a general error from any other failure.
        if reported.is_some() && again() && (db != usize::MAX || again()) {
            return reported;
        }
    }
    None
}

/// An answer saying a table is not there, or is there already, which the page
/// did not say before. A quote added to a value does neither to a table: the
/// database is being rebuilt or is broken, whatever was sent.
fn table_missing(body: &str, base_body: &str) -> bool {
    let says = |text: &str| {
        let low = text.to_ascii_lowercase();
        low.contains("no such table")
            || low.lines().any(|line| {
                line.split(" already exists")
                    .next()
                    .filter(|before| before.len() < line.len())
                    .is_some_and(|before| {
                        let mut words = before.split_whitespace().rev();
                        words.next().is_some() && words.next() == Some("table")
                    })
            })
    };
    says(body) && !says(base_body)
}

/// (status, body) of a raw response; a bare body string counts as a 200.
pub fn split_resp(raw: &str) -> (u16, &str) {
    if raw.starts_with("HTTP/") {
        let status = raw
            .split_whitespace()
            .nth(1)
            .and_then(|x| x.parse().ok())
            .unwrap_or(0);
        let body = raw
            .find("\r\n\r\n")
            .map(|i| &raw[i + 4..])
            .or_else(|| raw.find("\n\n").map(|i| &raw[i + 2..]))
            .unwrap_or("");
        (status, body)
    } else {
        (200, raw)
    }
}

/// burp.Ze27.Za, runtime-dumped: the "general error" words (case-insensitive).
pub const GENERIC_ERROR_WORDS: [&str; 6] =
    ["error", "exception", "illegal", "invalid", "fail", "stack"];

/// burp.Zbpt.ZJ: a new 5xx status, or a general error word the baseline
/// response did not contain.
pub fn generic_error_in(
    status: u16,
    body: &str,
    base_status: u16,
    base_body: &str,
) -> Option<&'static str> {
    // Without a baseline response there is nothing to compare against.
    if base_status == 0 && base_body.is_empty() {
        return None;
    }
    if (500..600).contains(&status) && !(500..600).contains(&base_status) {
        return Some("HTTP 5xx");
    }
    let low = body.to_ascii_lowercase();
    let base = base_body.to_ascii_lowercase();
    GENERIC_ERROR_WORDS
        .iter()
        .copied()
        .find(|w| low.contains(w) && !base.contains(w))
}

/// burp.Zguq subclasses: the boolean payload shapes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SqlBoolShape {
    /// burp.Zguz: `<r>{q} or {q}{n}{q}={q}{v}`
    Or,
    /// burp.Zgut: `<r>{q} or {n}={v}-- `
    OrComment,
    /// burp.Zgua: `{q} and {q}{n}{q}={q}{v}`
    And,
    /// burp.Zgu3: `{q} and {n}={v}-- `
    AndComment,
}

/// burp.Zguq: positive/negative payload generator for one shape and quote.
pub struct SqlBoolGen {
    shape: SqlBoolShape,
    quote: String,
    pos: usize,
    neg: usize,
}

impl SqlBoolGen {
    pub fn new(shape: SqlBoolShape, quote: &str) -> Self {
        SqlBoolGen {
            shape,
            quote: quote.to_string(),
            pos: 0,
            neg: 0,
        }
    }
    fn render(&self, r: u32, n: u32, v: &str) -> String {
        let q = &self.quote;
        match self.shape {
            SqlBoolShape::Or => format!("{r}{q} or {q}{n}{q}={q}{v}"),
            SqlBoolShape::OrComment => format!("{r}{q} or {n}={v}-- "),
            SqlBoolShape::And => format!("{q} and {q}{n}{q}={q}{v}"),
            SqlBoolShape::AndComment => format!("{q} and {n}={v}-- "),
        }
    }
    /// Zguq.ZS: n in [1000,10000) compared with itself; unquoted, every
    /// fourth (starting with the first) compares with "0n" (still equal).
    pub fn positive_with(&mut self, r: u32, n: u32) -> String {
        let quoted = !self.quote.is_empty();
        let v = if !quoted && self.pos.is_multiple_of(4) {
            format!("0{n}")
        } else {
            n.to_string()
        };
        self.pos += 1;
        self.render(r, n, &v)
    }
    /// Zguq.ZN: m in [1009,9990) compared with m+k (k in [1,10)); every
    /// fourth (the second, sixth, ...) with m+quote (quoted) or m+"0".
    pub fn negative_with(&mut self, r: u32, m: u32, k: u32) -> String {
        let v = if self.neg % 4 == 1 {
            if self.quote.is_empty() {
                format!("{m}0")
            } else {
                format!("{m}{}", self.quote)
            }
        } else {
            (m + k).to_string()
        };
        self.neg += 1;
        self.render(r, m, &v)
    }
    pub fn positive(&mut self) -> String {
        use rand::Rng;
        let mut g = rand::thread_rng();
        let (r, n) = (
            g.gen_range(10_000_000..100_000_000),
            g.gen_range(1000..10000),
        );
        self.positive_with(r, n)
    }
    pub fn negative(&mut self) -> String {
        use rand::Rng;
        let mut g = rand::thread_rng();
        let (r, m, k) = (
            g.gen_range(10_000_000..100_000_000),
            g.gen_range(1009..9990),
            g.gen_range(1..10),
        );
        self.negative_with(r, m, k)
    }
}

/// The `or` pairs for a value that selects nothing, as what a crawl types
/// into a search field often does. The tests above take the base response for
/// the true side; here it is the false one, and `or` with a true comparison
/// shows more. Burp does not test this.
///
/// A filter that refuses `'1'='1` answers the true side differently as well.
/// So a true comparison that `and` makes false again must look like the base
/// response.
fn or_shows_more<F: FnMut(&str) -> Option<Vec<u8>>>(
    value: &str,
    baseline: &[u8],
    accuracy: webprobe_variations::Accuracy,
    numeric: bool,
    sent: &std::cell::RefCell<&mut F>,
) -> Option<SqlBoolHit> {
    let quoted = [(SqlBoolShape::Or, "'"), (SqlBoolShape::OrComment, "'")];
    let unquoted = numeric.then_some((SqlBoolShape::Or, ""));
    for (shape, q) in unquoted.into_iter().chain(quoted) {
        let r#gen = std::cell::RefCell::new(SqlBoolGen::new(shape, q));
        let (t, f) = (
            std::cell::RefCell::new(None::<String>),
            std::cell::RefCell::new(None::<String>),
        );
        let attributes = webprobe_variations::differential(
            Some(baseline),
            accuracy,
            || {
                let p = format!("{value}{}", r#gen.borrow_mut().negative());
                f.borrow_mut().get_or_insert_with(|| p.clone());
                (sent.borrow_mut())(&p)
            },
            || {
                let p = format!("{value}{}", r#gen.borrow_mut().positive());
                t.borrow_mut().get_or_insert_with(|| p.clone());
                (sent.borrow_mut())(&p)
            },
        );
        let Some(attributes) = attributes else {
            continue;
        };
        let undone = match shape {
            SqlBoolShape::OrComment => format!("{value}{q} or 4127=4127 and 2000=2003-- "),
            _ => format!("{value}{q} or {q}4127{q}={q}4127{q} and {q}2000{q}={q}2003"),
        };
        let base = webprobe_variations::fingerprint(baseline);
        let control = webprobe_variations::fingerprint(&(sent.borrow_mut())(&undone)?);
        if (attributes.iter()).all(|k| control.get(k) == base.get(k)) {
            return Some(SqlBoolHit {
                positive: t.into_inner().unwrap_or_default(),
                negative: f.into_inner().unwrap_or_default(),
                attributes,
            });
        }
    }
    None
}

pub struct SqlBoolHit {
    pub positive: String,
    pub negative: String,
    pub attributes: Vec<webprobe_variations::Attr>,
}

/// burp.Zppj.Zi -> ZL(""), ZL("'"), then the numeric pairs (Zppj.Zh).
/// String pairs are appended to the value (Zx4k mode 1); numeric pairs
/// replace it (mode 0). Each attempt runs Burp's differential engine.
/// The unquoted attempt is gated on Burp's insertion-point predicate
/// (Zgx0.ZO()/Zs(), not decompilable here); WebProbe uses "value is
/// numeric" for it (inferred).
pub fn run_sql_boolean_check<F: FnMut(&str) -> Option<Vec<u8>>>(
    value: &str,
    baseline: &[u8],
    speed: ScanSpeed,
    accuracy: webprobe_variations::Accuracy,
    mut send: F,
) -> Option<SqlBoolHit> {
    let numeric = !value.is_empty() && value.chars().all(|c| c.is_ascii_digit());
    let mut quotes: Vec<&str> = Vec::new();
    if numeric {
        quotes.push("");
    }
    quotes.push("'");
    let mut shapes = vec![SqlBoolShape::Or, SqlBoolShape::OrComment];
    if speed >= ScanSpeed::Normal {
        shapes.extend([SqlBoolShape::And, SqlBoolShape::AndComment]);
    }
    let sent = std::cell::RefCell::new(&mut send);
    for q in quotes {
        for shape in &shapes {
            let r#gen = std::cell::RefCell::new(SqlBoolGen::new(*shape, q));
            let (fp, fnn) = (
                std::cell::RefCell::new(None::<String>),
                std::cell::RefCell::new(None::<String>),
            );
            let attrs = webprobe_variations::differential(
                Some(baseline),
                accuracy,
                || {
                    let p = format!("{value}{}", r#gen.borrow_mut().positive());
                    fp.borrow_mut().get_or_insert_with(|| p.clone());
                    (sent.borrow_mut())(&p)
                },
                || {
                    let p = format!("{value}{}", r#gen.borrow_mut().negative());
                    fnn.borrow_mut().get_or_insert_with(|| p.clone());
                    (sent.borrow_mut())(&p)
                },
            );
            if let Some(attributes) = attrs {
                return Some(SqlBoolHit {
                    positive: fp.into_inner().unwrap_or_default(),
                    negative: fnn.into_inner().unwrap_or_default(),
                    attributes,
                });
            }
        }
    }
    if let Some(hit) = or_shows_more(value, baseline, accuracy, numeric, &sent) {
        return Some(hit);
    }
    // burp.Zppj.Zh: numeric pairs replacing the value (Zht3 cycles the lists).
    if speed >= ScanSpeed::Normal {
        const T: [&str; 4] = ["(select abs(1))", "(select 1)", "1", "000001"];
        const F: [&str; 4] = ["(select sba(1))", "(seletc 1)", "0", "100000"];
        let (ip, ineg) = (std::cell::Cell::new(0usize), std::cell::Cell::new(0usize));
        let attrs = webprobe_variations::differential(
            Some(baseline),
            accuracy,
            || {
                let p = T[ip.get() % 4];
                ip.set(ip.get() + 1);
                (sent.borrow_mut())(p)
            },
            || {
                let p = F[ineg.get() % 4];
                ineg.set(ineg.get() + 1);
                (sent.borrow_mut())(p)
            },
        );
        if let Some(attributes) = attrs {
            return Some(SqlBoolHit {
                positive: T[0].into(),
                negative: F[0].into(),
                attributes,
            });
        }
    }
    None
}
