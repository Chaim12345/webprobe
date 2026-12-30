# Proxy history shows a request while it is under way

A proxied request was in Proxy history only when it was over. One that took
thirty seconds could not be seen for that time, and one that was held in
Intercept looked as if it had never been made.

- A request that takes longer than a moment is on top of the table, without a
  number. The Notes column says how far it is: "Not sent yet", "Sent, no
  complete response yet" or "Response not passed on yet".
- You can select it, read it, and send it to Repeater or Intruder.
- When it is over it gets its number and its response, and stays selected.
- A request that is still under way when you close the project is saved, with a
  note that says so.
- A response that arrives after you opened another project no longer ends up in
  that project's history.
