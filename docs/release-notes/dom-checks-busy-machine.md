# DOM checks on a busy machine

A DOM check leaves a page when it has nothing left to do. On a machine under load
it could leave too early and miss what the page did next:

- A timer that is due and has not run yet is waited for past the usual five
  seconds, up to fifteen, within the time you allow for each item.
- A page that asked for the browser's file system is waited for as long, until it
  answers. It was less than three seconds.
- What a page does while it is asked whether it is done is looked at as well.
