using System;
using Xunit;

namespace OpenHttpa.Tests
{
    public class ClientTests
    {
        [Fact]
        public void DisposingTwiceIsHarmlessAndUseAfterwardsIsAnError()
        {
            var client = new OpenHttpaClient();
            client.Dispose();
            client.Dispose();
            Assert.Throws<ObjectDisposedException>(
                () => client.Chat("http://127.0.0.1:1", "llama3", "hello"));
        }

        [Theory]
        [InlineData("not a uri")]
        [InlineData("http://127.0.0.1:1")]
        public void AnInvalidOrUnreachableServerIsAnError(string endpoint)
        {
            using var client = new OpenHttpaClient();
            var e = Assert.Throws<Exception>(() => client.Chat(endpoint, "llama3", "hello"));
            Assert.Contains("failed", e.Message);
        }

        /// <summary>Needs a server, so it only runs if OPENHTTPA_SERVER is set.</summary>
        [Fact]
        public void AServerAnswers()
        {
            var server = Environment.GetEnvironmentVariable("OPENHTTPA_SERVER");
            if (string.IsNullOrEmpty(server)) return;
            using var client = new OpenHttpaClient();
            Assert.Contains("Hello", client.Chat(server, "llama3", "Hello"));
        }
    }
}
