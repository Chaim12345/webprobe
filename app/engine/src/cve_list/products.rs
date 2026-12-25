//! Which records are about a technology [`crate::tech_detect`] names.

/// A technology whose version can be looked up.
pub struct Product {
    /// Its name in `tech_detect`.
    pub tech: &'static str,
    /// The vendor and product names of the records, in small letters and with
    /// spaces for underscores. Both must match: `drupal`'s `next.js` is a
    /// module of Drupal's, and `enphase`'s `envoy` a power meter.
    pub names: &'static [(&'static str, &'static str)],
    /// How many numbers a version of it has at least. `Apache/2.4` says too
    /// little to compare; WordPress 6.4 is a whole version.
    pub parts: usize,
}

const fn p(
    tech: &'static str,
    parts: usize,
    names: &'static [(&'static str, &'static str)],
) -> Product {
    Product { tech, names, parts }
}

/// Read from the records of 2026-12-25. Left out, and so "not looked up":
/// - technologies whose version `tech_detect` cannot see;
/// - Microsoft IIS, ASP.NET and ASP.NET MVC: their headers show a branch,
///   and the records are about Windows updates;
/// - Jekyll: there is no record of it;
/// - browser libraries, which the Retire.js check looks up.
pub const PRODUCTS: &[Product] = &[
    p(
        "Nginx",
        3,
        &[
            ("f5", "nginx open source"),
            ("f5", "nginx"),
            ("nginx", "nginx"),
            ("[unknown]", "nginx"),
            ("n/a", "nginx"),
        ],
    ),
    p(
        "Apache HTTP Server",
        3,
        &[
            ("apache software foundation", "apache http server"),
            ("n/a", "apache http server"),
            ("apache", "http server"),
            ("apache", "apache http server"),
            ("n/a", "httpd"),
        ],
    ),
    p("OpenResty", 4, &[("openresty", "openresty")]),
    p(
        "Gunicorn",
        3,
        &[
            ("gunicorn", "gunicorn"),
            ("benoitc", "gunicorn"),
            ("benoitc", "benoitc/gunicorn"),
            ("n/a", "gunicorn"),
        ],
    ),
    p(
        "Jetty",
        3,
        &[
            ("the eclipse foundation", "eclipse jetty"),
            ("eclipse foundation", "eclipse jetty"),
            ("eclipse foundation", "jetty"),
            ("eclipse", "jetty.project"),
            ("eclipse", "jetty"),
            ("jetty", "jetty.project"),
            ("eclipse jetty", "jetty"),
            ("eclipse jetty", "eclipse jetty"),
        ],
    ),
    p(
        "Apache Tomcat",
        3,
        &[
            ("apache software foundation", "apache tomcat"),
            ("apache", "tomcat"),
            ("n/a", "apache tomcat"),
            ("apache", "apache tomcat"),
            ("n/a", "tomcat"),
        ],
    ),
    p(
        "Werkzeug",
        3,
        &[
            ("pallets", "werkzeug"),
            ("palletsprojects", "werkzeug"),
            ("n/a", "werkzeug"),
        ],
    ),
    p("Squid", 2, &[("squid-cache", "squid"), ("n/a", "squid")]),
    p(
        "PHP",
        3,
        &[("php group", "php"), ("php", "php"), ("n/a", "php")],
    ),
    p("Next.js", 3, &[("vercel", "next.js"), ("zeit", "next.js")]),
    p("Phusion Passenger", 3, &[("phusion", "passenger")]),
    p(
        "WordPress",
        2,
        &[
            ("wordpress", "wordpress"),
            ("wordpress", "wordpress-develop"),
            ("wordpress foundation", "wordpress"),
            ("wordpress.org", "wordpress"),
            ("automattic", "wordpress"),
            ("n/a", "wordpress"),
        ],
    ),
    p(
        "Drupal",
        2,
        &[
            ("drupal", "drupal core"),
            ("drupal.org", "drupal core"),
            ("drupal", "drupal"),
            ("drupal.org", "drupal"),
            ("drupal core", "drupal core"),
            ("n/a", "drupal"),
        ],
    ),
    p(
        "Joomla",
        3,
        &[
            ("joomla! project", "joomla! cms"),
            ("joomla!", "joomla!"),
            ("joomla!", "joomla! core"),
            ("joomla", "joomla!"),
            ("n/a", "joomla"),
        ],
    ),
    p(
        "Ghost",
        3,
        &[
            ("tryghost", "ghost"),
            ("ghost foundation", "ghost"),
            ("ghost", "ghost"),
        ],
    ),
    p("Hugo", 3, &[("gohugoio", "hugo"), ("gohugo", "hugo")]),
    p("Gatsby", 3, &[("gatsbyjs", "gatsby")]),
    p(
        "Jenkins",
        2,
        &[
            ("jenkins project", "jenkins"),
            ("jenkins", "jenkins"),
            ("[unknown]", "jenkins"),
            ("unspecified", "jenkins"),
            ("cloudbees", "jenkins"),
        ],
    ),
];

pub fn product(tech: &str) -> Option<&'static Product> {
    PRODUCTS.iter().find(|p| p.tech == tech)
}

/// A vendor or product name as the table writes it.
pub fn plain(name: &str) -> String {
    let name = name.replace('_', " ").replace('\\', "").to_lowercase();
    name.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The technology the records of `vendor` and `name` are about.
pub fn of(vendor: &str, name: &str) -> Option<&'static Product> {
    let (vendor, name) = (plain(vendor), plain(name));
    let is = |(v, n): &(&str, &str)| *v == vendor && *n == name;
    PRODUCTS.iter().find(|p| p.names.iter().any(is))
}
