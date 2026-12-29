# Addresses that a script puts together are crawled

The scanner read whole addresses from scripts, such as `"/api/orders"`, and missed those a script builds: `` `${API}/users/${id}/orders` `` or `this.host + "/search?q=" + term`. It now fills in the base, from what its name was last given (`const API = "/api/v1"`), and puts `1` where the script puts a value. The addresses join the crawl and the issue "Endpoints named in script". A base that is not known is taken for the site itself, and a name of one or two letters is only followed nearby, as minified code uses the same few again and again.
