Montoya settings panels against Burp Suite Professional 2026.7.1 (build 51467), #635.

SettingsCorpus.java  the corpus: the four setting factories with every
                     overload and bad argument, SettingsPanelBuilder (title,
                     keywords, persistence, duplicate names), and the values a
                     SettingsPanelWithData returns before registration, after
                     registration, and after its UI is built
SettingsExt.java     the extension that runs it inside Burp; Burp's panels
                     build Swing fields, so this corpus cannot run headless
burp-2026.7.1-settings.txt its output; two runs were byte-identical

Capture: Burp 2026.7.1 on Xvfb with an isolated profile (user.home and
prefs under /var/tmp), the extension loaded from a user config file;
panels use SettingsPanelPersistence.NONE so nothing is stored.

What it shows about Burp:
- A panel returns 0, false and "" for every key until its UI is built,
  even after registerSettingsPanel: the defaults are written into the
  store when uiComponent() builds the fields.
- After that a getter of the wrong type throws IllegalStateException
  "Value for <name> is not a boolean" / "an integer" / "a string"; an
  unknown name still returns 0, false or "".
- In the (String, String[, default]) overloads the first string is a
  section header and the second is the setting's name.
- stringSetting(name, null) is accepted; every getter then throws.
- An extension can register only one settings panel.
