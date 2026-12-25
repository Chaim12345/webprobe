//! One step of a Decoder recipe: an operation by its name, with or without
//! arguments.

use crate::arg_ops::{self, BUILT_IN, MAX_OUTPUT};
use crate::decoder_ops::{self, DecodeError};

/// An operation and its arguments. The names are those of the conversion
/// tags: `decoder_ops::parse_op` and the table in `arg_ops`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Step {
    pub op: String,
    /// As a user writes them. May hold a key: not for logs.
    pub args: Vec<String>,
}

/// Without the arguments, since one of them may be a key.
impl std::fmt::Debug for Step {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Step({}, {} arguments)", self.op, self.args.len())
    }
}

impl Step {
    /// The operation `op` without arguments.
    pub fn plain(op: impl Into<String>) -> Step {
        Step {
            op: op.into(),
            args: Vec::new(),
        }
    }

    /// The operation's row in the table, when it is one that takes arguments.
    fn built_in(&self) -> Option<&'static arg_ops::BuiltIn> {
        arg_ops::find(&self.op).map(|i| &BUILT_IN[i])
    }

    /// The name of the stored key the step uses, when its key is written as
    /// `key:` and a name and not as the key itself.
    pub fn key_name(&self) -> Option<&str> {
        let at = self.built_in()?.key_param()?;
        arg_ops::key_name(self.args.get(at)?)
    }

    /// The step as one line for a project file: the operation, and the name
    /// of its stored key when it uses one. No other argument is in it, since
    /// one may be a key.
    pub fn saved_op(&self) -> String {
        match self.key_name() {
            Some(name) => format!("{} {}{name}", self.op, arg_ops::KEY_PREFIX),
            None => self.op.clone(),
        }
    }

    /// The step of a line made by [`Step::saved_op`].
    pub fn from_saved_op(line: &str) -> Step {
        let named = line.split_once(' ').and_then(|(op, rest)| {
            let built_in = &BUILT_IN[arg_ops::find(op)?];
            let at = built_in.key_param()?;
            arg_ops::key_name(rest)?;
            let mut args = vec![String::new(); built_in.max];
            args[at] = rest.to_string();
            Some(Step {
                op: op.to_string(),
                args,
            })
        });
        named.unwrap_or_else(|| Step::plain(line))
    }

    /// Run the step where no key store is at hand: a key given by its name
    /// is an error.
    pub fn run(&self, input: &[u8]) -> Result<Vec<u8>, DecodeError> {
        self.run_with(input, &|name| {
            Err(DecodeError(format!(
                "the key \"{name}\" cannot be looked up here: no key store is open"
            )))
        })
    }

    /// Run the step. Arguments left empty at the end count as not given.
    /// `stored_key` gives the bytes of the stored key of a name, or says why
    /// it cannot.
    pub fn run_with(
        &self,
        input: &[u8],
        stored_key: &dyn Fn(&str) -> Result<Vec<u8>, DecodeError>,
    ) -> Result<Vec<u8>, DecodeError> {
        // The key of a name goes to the operation as `hex:` and its bytes.
        let stored = match self.key_name() {
            Some(name) => {
                let mut arg = b"hex:".to_vec();
                arg.extend(arg_ops::hex_encode(&stored_key(name)?));
                Some(arg)
            }
            None => None,
        };
        let key_at = self.built_in().and_then(arg_ops::BuiltIn::key_param);
        let mut args: Vec<&[u8]> = self.args.iter().map(String::as_bytes).collect();
        if let (Some(arg), Some(at)) = (&stored, key_at) {
            args[at] = arg;
        }
        while args.last().is_some_and(|a| a.is_empty()) {
            args.pop();
        }
        if let Some(op) = decoder_ops::parse_op(&self.op) {
            if !args.is_empty() {
                return Err(DecodeError(format!("{} takes no argument", self.op)));
            }
            return decoder_ops::apply_bytes(op, input);
        }
        let Some(built_in) = self.built_in() else {
            return Err(DecodeError(format!("unknown operation '{}'", self.op)));
        };
        if args.len() > built_in.max {
            return Err(DecodeError(format!(
                "{} takes at most {} arguments",
                built_in.name, built_in.max
            )));
        }
        // An empty argument that is needed is an empty text: "replace with
        // nothing" is one. The operation says when it cannot use it.
        while args.len() < built_in.min {
            args.push(b"");
        }
        let out = (built_in.run)(&args, input)?;
        if out.len() > MAX_OUTPUT {
            return Err(DecodeError(format!(
                "the result is over the {} MiB limit",
                MAX_OUTPUT >> 20
            )));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(op: &str, args: &[&str]) -> Step {
        Step {
            op: op.into(),
            args: args.iter().map(|a| (*a).to_string()).collect(),
        }
    }

    #[test]
    fn both_kinds_of_operation_run() {
        assert_eq!(step("base64-encode", &[]).run(b"hi").unwrap(), b"aGk=");
        assert_eq!(step("hash:SHA-1", &[]).run(b"abc").unwrap().len(), 40);
        // RFC 2202, test case 2.
        assert_eq!(
            step("hmac-md5", &["Jefe"])
                .run(b"what do ya want for nothing?")
                .unwrap(),
            b"750c783e6ab0b503eaa86e310a5db738"
        );
    }

    #[test]
    fn aes_encrypts_and_decrypts() {
        let args = [
            "0123456789abcdef",
            "AES/CBC/PKCS5Padding",
            "abcdef0123456789",
        ];
        let sealed = step("aes-encrypt", &args).run(b"text").unwrap();
        assert_eq!(sealed.len(), 16);
        assert_eq!(step("aes-decrypt", &args).run(&sealed).unwrap(), b"text");
    }

    #[test]
    fn empty_arguments_at_the_end_are_not_given() {
        let args = ["0123456789abcdef", "ECB", "", ""];
        assert!(step("aes-encrypt", &args).run(b"text").is_ok());
        // An empty mode before a vector is the usual mode, CBC.
        let key = "0123456789abcdef";
        let iv = "abcdef0123456789";
        assert_eq!(
            step("aes-encrypt", &[key, "", iv]).run(b"text").unwrap(),
            step("aes-encrypt", &[key, "CBC", iv]).run(b"text").unwrap()
        );
        assert_eq!(step("replace", &["a", ""]).run(b"banana").unwrap(), b"bnn");
        assert_eq!(step("base64-encode", &[""]).run(b"hi").unwrap(), b"aGk=");
    }

    #[test]
    fn what_cannot_run_says_why() {
        for (op, args) in [
            ("nope", &[][..]),
            ("md5", &["x"][..]),
            ("xor", &["a", "b"][..]),
            ("xor", &[][..]),
            ("aes-encrypt", &["short"][..]),
        ] {
            assert!(step(op, args).run(b"text").is_err(), "{op}");
        }
    }

    #[test]
    fn every_operation_names_each_of_its_arguments() {
        for op in BUILT_IN {
            assert_eq!(op.params.len(), op.max, "{}", op.name);
        }
    }

    /// Made up for these tests; no real key.
    const STORED_KEY: &[u8] = b"Jefe";

    fn stored(name: &str) -> Result<Vec<u8>, DecodeError> {
        match name {
            "signing" => Ok(STORED_KEY.to_vec()),
            _ => Err(DecodeError(format!("no key {name}"))),
        }
    }

    #[test]
    fn a_key_can_be_given_by_its_name() {
        let text = b"what do ya want for nothing?";
        let by_name = step("hmac-md5", &["key:signing"]);
        assert_eq!(by_name.key_name(), Some("signing"));
        assert_eq!(
            by_name.run_with(text, &stored).unwrap(),
            step("hmac-md5", &["Jefe"]).run(text).unwrap()
        );
        // The second argument of "Sign as JWT" is its key.
        let token = step("jwt", &["HS256", "key: signing "]);
        assert_eq!(
            token.run_with(b"{}", &stored).unwrap(),
            step("jwt", &["HS256", "Jefe"]).run(b"{}").unwrap()
        );
        // A name that is not there, and a place without a key store.
        let missing = step("xor", &["key:other"]);
        assert_eq!(
            missing.run_with(text, &stored).unwrap_err().0,
            "no key other"
        );
        assert!(by_name.run(text).unwrap_err().0.contains("signing"));
    }

    #[test]
    fn only_a_key_argument_can_be_a_name() {
        // "text:" in front keeps a key that starts with "key:" as it is.
        let literal = step("hmac-md5", &["text:key:signing"]);
        assert_eq!(literal.key_name(), None);
        assert_ne!(
            literal.run(b"abc").unwrap(),
            step("hmac-md5", &["key:signing"])
                .run_with(b"abc", &stored)
                .unwrap()
        );
        // "Replace" has no key: its arguments are text whatever they say.
        let replace = step("replace", &["key:signing", "x"]);
        assert_eq!(replace.key_name(), None);
        assert_eq!(replace.run(b"a key:signing").unwrap(), b"a x");
        // Neither has an operation without arguments.
        assert_eq!(Step::plain("md5").key_name(), None);
    }

    #[test]
    fn a_project_line_holds_the_name_of_a_key_and_no_other_argument() {
        let args = ["key:my key", "AES/CBC/PKCS5Padding", "abcdef0123456789"];
        let line = step("aes-encrypt", &args).saved_op();
        assert_eq!(line, "aes-encrypt key:my key");
        let back = Step::from_saved_op(&line);
        assert_eq!(back.args, ["key:my key", "", "", ""]);
        assert_eq!(back.key_name(), Some("my key"));
        // A key that is written out is not in the line.
        let held = step("aes-encrypt", &["0123456789abcdef"]).saved_op();
        assert_eq!(held, "aes-encrypt");
        assert_eq!(Step::from_saved_op(&held), Step::plain("aes-encrypt"));
        // What is not such a line is the name of an operation, as before.
        for line in ["hash:SHA-1", "replace key:x", "nope key:x", "md5 key:x"] {
            assert_eq!(Step::from_saved_op(line), Step::plain(line), "{line}");
        }
    }

    #[test]
    fn debug_output_leaves_the_arguments_out() {
        assert!(!format!("{:?}", step("xor", &["k3y"])).contains("k3y"));
    }
}
