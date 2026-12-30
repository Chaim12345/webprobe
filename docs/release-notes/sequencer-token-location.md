# Sequencer: where the token is

- A custom token location can be anywhere in the response, its headers included,
  such as the code in the address of a redirection. "Configure" opens the same
  form as Intruder's "Grep - Extract": a start and an end, or a regular
  expression whose first group is the token. Before, it was a regular expression
  over the body only, and the button did nothing.
- The page shows the token that the chosen location has in the selected response.
- A response that sets a cookie twice gives the last value that is not empty, which
  is the one a browser keeps. The first was taken, often the session that had just
  ended. Cookie names are told apart by case.
- A dot in a new expression also matches a line break, as in Intruder. Saved
  expressions keep their meaning.
