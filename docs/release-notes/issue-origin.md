# Issues name the site they were found on

The Host column of the issue list and the Host line of an advisory showed the
host alone, so issues of two sites on one machine looked the same. As in
Burp, they show the protocol, the host and the port that is not the protocol's
own: `http://shop.test:8080`. The list can be sorted and filtered by it. When the
traffic does not say which protocol it was, or the host was seen on both and
the issue's path does not tell them apart, they show the host without one.
