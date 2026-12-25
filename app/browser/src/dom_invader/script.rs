//! The script that runs in a page, made for one connection and one canary.

/// The name the script has in a call stack.
pub(crate) const SOURCE_NAME: &str = "webprobe-dom-invader.js";

#[cfg(unix)]
const HOOK_JS: &str = include_str!("hook.js");

/// Every sink the script can name. They are the names the scanner's DOM
/// checks use (`webprobe_active_checks::checks::dom`); a test of the desktop
/// program, which has both, keeps the two in step.
pub const SINKS: &[&str] = &[
    "document.write",
    "document.writeln",
    "element.innerHTML",
    "element.outerHTML",
    "element.insertAdjacentHTML",
    "iframe.srcdoc",
    "eval",
    "Function",
    "setTimeout",
    "setInterval",
    "window.open",
    "location",
    "document.cookie",
    "document.domain",
    "document.title",
    "window.name",
    "localStorage.setItem.name",
    "localStorage.setItem.value",
    "sessionStorage.setItem.name",
    "sessionStorage.setItem.value",
    "history.pushState",
    "history.replaceState",
    "JSON.parse",
    "document.evaluate",
    "xhr.open.url",
    "xhr.setRequestHeader.name",
    "xhr.setRequestHeader.value",
    "websocket",
    "postMessage",
    "script.text",
    "input.value",
    "anchor.href",
    "anchor.target",
    "form.action",
    "button.formaction",
    "input.formaction",
    "element.setAttribute.onclick",
    "element.setAttribute.srcdoc",
    "element.setAttribute.href",
    "element.setAttribute.action",
    "element.setAttribute.src",
    "element.setAttribute.data",
    "element.setAttribute.formaction",
];

/// Every source the script can name.
pub const SOURCES: &[&str] = &[
    "location.search",
    "location.hash",
    "location.pathname",
    "document.referrer",
    "document.cookie",
    "window.name",
    "localStorage",
    "sessionStorage",
];

/// What stands before the attribute's name in a `setAttribute` sink.
#[cfg(unix)]
const SET_ATTRIBUTE: &str = "element.setAttribute.";

/// The names and secrets of one connection: random, and in no place a page
/// can read.
#[cfg(unix)]
pub(crate) struct Names {
    /// The function the script reports with.
    pub binding: String,
    /// What each real report starts with.
    pub secret: String,
    /// The event that tells the script its document is in scope.
    pub signal: String,
}

/// The script every new document gets. It watches nothing until [`allow`]
/// names the document's address.
#[cfg(unix)]
pub(crate) fn build(names: &Names, canary: &str, clobbering: bool) -> String {
    let text = |value: &str| serde_json::Value::from(value).to_string();
    let attributes: Vec<&str> = (SINKS.iter())
        .filter_map(|sink| sink.strip_prefix(SET_ATTRIBUTE))
        .collect();
    HOOK_JS
        .replace("%BINDING%", &names.binding)
        .replace("%SIGNAL%", &names.signal)
        .replace("%SECRET%", &text(&names.secret))
        .replace("%GADGET%", super::GADGET_MARK)
        .replace("%CANARY%", &text(canary))
        .replace("%CLOBBERING%", if clobbering { "true" } else { "false" })
        .replace("%ATTRIBUTES%", &serde_json::json!(attributes).to_string())
}

/// The script of a gadget run: each of [`super::GADGET_NAMES`] becomes a
/// property of `Object.prototype` that holds the canary and its own name,
/// unless the page's world has the name already. Not enumerable, so that a
/// page's loops over its objects do not change.
#[cfg(unix)]
pub(crate) fn gadgets(canary: &str) -> String {
    format!(
        "(function () {{ var names = {}; for (var i = 0; i < names.length; i++) {{ try {{ if (!(names[i] in Object.prototype)) {{ Object.defineProperty(Object.prototype, names[i], {{value: \"{canary}{}\" + names[i] + \"-\", writable: true, configurable: true, enumerable: false}}); }} }} catch (e) {{}} }} }})();",
        serde_json::json!(super::GADGET_NAMES),
        super::GADGET_MARK,
    )
}

/// The small script that runs after [`build`]'s and tells it that the
/// documents at `addresses` are in scope.
#[cfg(unix)]
pub(crate) fn allow(names: &Names, addresses: &[String]) -> String {
    format!(
        "try {{ window.dispatchEvent(new CustomEvent(\"{}\", {{detail: {}}})); }} catch (e) {{}}",
        names.signal,
        serde_json::json!(addresses)
    )
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// Every name in the lists is one the script can send. A result with a
    /// name that is not in the lists is refused when it arrives.
    #[test]
    fn the_script_names_what_the_lists_name() {
        let quoted: Vec<&str> = HOOK_JS.split('"').skip(1).step_by(2).collect();
        for name in SINKS.iter().chain(SOURCES) {
            let name = name
                .strip_prefix(SET_ATTRIBUTE)
                .map_or(*name, |_| SET_ATTRIBUTE);
            // Two are put together in the script from an area and a suffix.
            let name = name.strip_prefix("localStorage").unwrap_or(name);
            let name = name.strip_prefix("sessionStorage").unwrap_or(name);
            assert!(
                name.is_empty() || quoted.contains(&name),
                "{name} is not in the script"
            );
        }
        let names = Names {
            binding: "wpb".into(),
            secret: "TOPSECRET".into(),
            signal: "wps".into(),
        };
        let script = build(&names, "canary", false);
        assert!(script.contains("var CLOBBERING = false;"));
        assert!(build(&names, "canary", true).contains("var CLOBBERING = true;"));
        let run = gadgets("canary");
        assert!(
            run.contains(r#""canary-gadget-" + names[i] + "-""#),
            "{run}"
        );
        assert!(run.contains(r#""transport_url""#));
        assert!(!script.contains('%'), "a mark was left in the script");
        assert!(
            script.contains(r#"["onclick","srcdoc","href","action","src","data","formaction"]"#)
        );
        // The secret is in the script once, outside every function a page
        // can get hold of and print.
        assert_eq!(script.matches("TOPSECRET").count(), 1);
        assert!(script.contains("  var SECRET = \"TOPSECRET\";\n"));
        // An address cannot end the list it stands in.
        let odd = r#"http://a.test/"]}));alert(1);(["#.to_string();
        let allowed = allow(&names, std::slice::from_ref(&odd));
        assert!(
            allowed.contains(r#"{detail: ["http://a.test/\"]}));alert(1);(["]}"#),
            "{allowed}"
        );
    }
}
