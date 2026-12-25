using System;
using OpenHttpa;

var endpoint = Environment.GetEnvironmentVariable("OPENHTTPA_SERVER") ?? "http://127.0.0.1:8080";

// Verifies the server's attestation first, then sends the prompt encrypted.
// Throws if either fails.
using var client = new OpenHttpaClient();
Console.WriteLine(client.Chat(endpoint, "llama3", "What does attestation prove?"));
