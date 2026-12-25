# OpenHTTPA .NET Bindings

These bindings allow .NET/C# applications to natively communicate with OpenHTTPA enclaves using P/Invoke connected to the C-ABI layer of the core Rust library.

## Project Structure

- `OpenHttpaClient.cs`: The core C# API wrapping the native `libopenhttpa_c` library.
- `tests`: xUnit tests. The one that needs a server runs if `OPENHTTPA_SERVER` is set.
- `examples/DotNetApp`: An example that sends a confidential LLM prompt.

## Build Requirements

To build the native C library:

```bash
cargo build --release -p openhttpa-c
```

To build and run the .NET side, ensure you have the .NET 8.0+ SDK installed, and that the loader finds the
library:

```bash
LD_LIBRARY_PATH=../../target/release dotnet test tests
```

## Usage

See `examples/DotNetApp` for a complete example. In short:

```csharp
using (var client = new OpenHttpaClient())
{
    string response = client.Chat("https://enclave:8443", "llama3", "prompt");
}
```
