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

    /// Run the step. Arguments left empty at the end count as not given.
    pub fn run(&self, input: &[u8]) -> Result<Vec<u8>, DecodeError> {
        let mut args: Vec<&[u8]> = self.args.iter().map(String::as_bytes).collect();
        while args.last().is_some_and(|a| a.is_empty()) {
            args.pop();
        }
        if let Some(op) = decoder_ops::parse_op(&self.op) {
            if !args.is_empty() {
                return Err(DecodeError(format!("{} takes no argument", self.op)));
            }
            return decoder_ops::apply_bytes(op, input);
        }
        let Some(built_in) = arg_ops::find(&self.op).map(|i| &BUILT_IN[i]) else {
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

    #[test]
    fn debug_output_leaves_the_arguments_out() {
        assert!(!format!("{:?}", step("xor", &["k3y"])).contains("k3y"));
    }
}
