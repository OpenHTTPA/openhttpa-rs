# OpenHTTPA Java Bindings

These bindings allow Java applications to natively communicate with OpenHTTPA enclaves using JNI (Java Native Interface) connected to the core Rust library.

## Project Structure

- `org/openhttpa`: The core Java API (`ConfidentialClient.java`)
- `src/test/java/org/openhttpa`: JUnit tests. The one that needs a server runs if `OPENHTTPA_SERVER` is set.
- `examples/JavaApp`: An example that sends a confidential LLM prompt.

## Build Requirements

To build the native JNI library:

```bash
cargo build --release -p openhttpa-java
```

To build and run the Java side, ensure you have JDK 17+ installed.

## Usage

See `examples/JavaApp` for a complete example. In short:

```java
String response = ConfidentialClient.chat("https://enclave:8443", "llama3", "prompt");
```

Run with `-Djava.library.path` pointing at the directory of `libopenhttpa_java.so`.
