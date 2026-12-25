# Extension starter project

A Java extension for the Montoya API, which WebProbe and Burp Suite load.

1. Build it with Gradle and a JDK 21 or newer: `gradle jar`.
2. In WebProbe, open Extensions > Installed > Add, choose Java and select
   `build/libs/my-extension.jar`.
3. After a change, build again and reload the extension in the list.

The code starts in `src/main/java/Extension.java`. What it logs is under Output
of the selected extension. The API: Extensions > APIs, "Download Javadoc files".
