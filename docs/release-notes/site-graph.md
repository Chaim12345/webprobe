# The crawl tells the audit how the site fits together

The crawler now records how deep each address is and which page led to it. The audit uses this to choose what to attack next: addresses with parameters first, then parameter names it has not tried, then places near a finding, then pages closer to the start. The order changes while the scan runs, as findings arrive.
