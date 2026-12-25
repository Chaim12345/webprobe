plugins {
    java
}

repositories {
    mavenCentral()
}

dependencies {
    // Only to compile: the program that loads the extension has these classes.
    compileOnly("net.portswigger.burp.extensions:montoya-api:@VERSION@")
}

tasks.withType<JavaCompile>().configureEach {
    options.encoding = "UTF-8"
    options.release = 21
}
