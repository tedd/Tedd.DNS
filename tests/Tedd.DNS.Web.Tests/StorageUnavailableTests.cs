using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;

namespace Tedd.DNS.Web.Tests;

[TestClass]
public sealed class StorageUnavailableTests
{
    [TestMethod]
    public void StorageStatusFormatsOuterAndInnerErrors()
    {
        StorageStatus ok = StorageStatus.Available("sqlserver");
        Assert.IsTrue(ok.IsAvailable);
        Assert.AreEqual("sqlserver", ok.ModuleName);
        Assert.IsNull(ok.ErrorMessage);

        var inner = new InvalidOperationException("Login failed for user 'sa'.");
        var outer = new Exception("Could not open database.", inner);
        StorageStatus bad = StorageStatus.Unavailable("sqlserver", outer);
        Assert.IsFalse(bad.IsAvailable);
        Assert.AreEqual("sqlserver", bad.ModuleName);
        Assert.IsNotNull(bad.ErrorMessage);
        StringAssert.Contains(bad.ErrorMessage, "Could not open database.");
        StringAssert.Contains(bad.ErrorMessage, "Login failed for user 'sa'.");
    }

    [TestMethod]
    public async Task UnavailableIoModuleThrowsOnOperationsAndDisposesCleanly()
    {
        await using var io = new UnavailableIoModule("sqlserver", "Server unreachable");
        Assert.AreEqual("sqlserver", io.Name);

        var ex = await Assert.ThrowsExactlyAsync<InvalidOperationException>(async () => await io.GetConfigAsync());
        StringAssert.Contains(ex.Message, "sqlserver");
        StringAssert.Contains(ex.Message, "Server unreachable");
    }

    [TestMethod]
    public async Task HostedServicesStartCleanlyWhenStorageIsUnavailable()
    {
        StorageStatus status = StorageStatus.Unavailable("sqlserver", "Login failed for user 'sa'.");
        await using var io = new UnavailableIoModule(status.ModuleName, status.ErrorMessage!);
        IConfiguration configuration = new ConfigurationBuilder().Build();

        var watcher = new StoreWatcher(io, configuration, NullLogger<StoreWatcher>.Instance, status);
        var users = new UserDirectory(io, watcher);
        var setup = new SetupService(users, configuration, NullLogger<SetupService>.Instance, status);
        var host = new DnsServerHost(io, watcher, configuration, NullLoggerFactory.Instance, NullLogger<DnsServerHost>.Instance, status);
        var data = new DnsData(io, host);
        var settings = new SettingsService(io, watcher, new EphemeralDataProtectionProvider());
        var lists = new SubscribedListService(io, data, settings, new EmptyHttpClientFactory(), NullLogger<SubscribedListService>.Instance, configuration, null, status);
        var upgrade = new DataUpgradeService(io, users, watcher, lists, NullLogger<DataUpgradeService>.Instance, status);
        var queryLog = new QueryLogIndex(io, host, configuration, NullLogger<QueryLogIndex>.Instance, status);

        await watcher.StartAsync(CancellationToken.None);
        await setup.StartAsync(CancellationToken.None);
        await upgrade.StartAsync(CancellationToken.None);
        await host.StartAsync(CancellationToken.None);
        await lists.StartAsync(CancellationToken.None);
        await queryLog.StartAsync(CancellationToken.None);

        Assert.IsFalse(await setup.IsRequiredAsync());
        Assert.IsNull(host.Server);
        Assert.IsFalse(upgrade.IsPending);

        await queryLog.StopAsync(CancellationToken.None);
        await lists.StopAsync(CancellationToken.None);
        await host.StopAsync(CancellationToken.None);
        await upgrade.StopAsync(CancellationToken.None);
        await setup.StopAsync(CancellationToken.None);
        await watcher.StopAsync(CancellationToken.None);
    }

    [TestMethod]
    public async Task WebServerStartsAndBlocksLoginWhenSqlServerIsUnavailable()
    {
        string webAssembly = typeof(StorageStatus).Assembly.Location;
        Assert.IsTrue(File.Exists(webAssembly), $"Web assembly not found at {webAssembly}");

        int httpPort = GetFreeTcpPort();
        int closedSqlPort = GetFreeTcpPort();
        string baseUrl = $"http://127.0.0.1:{httpPort}";

        using var process = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = "dotnet",
                Arguments = $"\"{webAssembly}\"",
                WorkingDirectory = Path.GetDirectoryName(webAssembly)!,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            },
        };
        process.StartInfo.Environment["ASPNETCORE_URLS"] = baseUrl;
        process.StartInfo.Environment["TEDD_DNS_MODULE"] = "sqlserver";
        process.StartInfo.Environment["TEDD_DNS_CONFIG"] = $"Server=127.0.0.1,{closedSqlPort};Database=TeddDnsTest;User Id=sa;Password=WrongPassword123!;Connect Timeout=1;TrustServerCertificate=True;";
        process.StartInfo.Environment["Dns__Enabled"] = "false";

        var output = new System.Text.StringBuilder();
        process.OutputDataReceived += (_, e) => { if (e.Data is not null) lock (output) output.AppendLine(e.Data); };
        process.ErrorDataReceived += (_, e) => { if (e.Data is not null) lock (output) output.AppendLine(e.Data); };

        Assert.IsTrue(process.Start(), "Failed to start Tedd.DNS.Web process.");
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();

        try
        {
            using var handler = new HttpClientHandler { AllowAutoRedirect = false, UseProxy = false };
            using var client = new HttpClient(handler) { BaseAddress = new Uri(baseUrl), Timeout = TimeSpan.FromSeconds(5) };

            HttpResponseMessage? loginResponse = null;
            DateTimeOffset deadline = DateTimeOffset.UtcNow.AddSeconds(20);
            while (DateTimeOffset.UtcNow < deadline)
            {
                if (process.HasExited)
                {
                    string logs;
                    lock (output) logs = output.ToString();
                    Assert.Fail($"Tedd.DNS.Web exited prematurely with code {process.ExitCode}.\n{logs}");
                }
                try
                {
                    loginResponse = await client.GetAsync("/Account/Login");
                    break;
                }
                catch (HttpRequestException)
                {
                    await Task.Delay(200);
                }
            }

            Assert.IsNotNull(loginResponse, "Timed out waiting for Tedd.DNS.Web to respond on /Account/Login.");
            string html = await loginResponse.Content.ReadAsStringAsync();
            string serverLogs;
            lock (output) serverLogs = output.ToString();
            Assert.AreEqual(HttpStatusCode.OK, loginResponse.StatusCode, $"Response body:\n{html}\nServer logs:\n{serverLogs}");
            StringAssert.Contains(html, "Storage is not available");
            StringAssert.Contains(html, "sqlserver");
            Assert.IsFalse(html.Contains("name=\"Input.Password\"", StringComparison.Ordinal), "Password login input must not be rendered when storage is unavailable.");
            Assert.IsFalse(html.Contains("type=\"submit\"", StringComparison.Ordinal), "Login submit button must not be rendered when storage is unavailable.");

            // Visiting / must not crash or redirect to /setup.
            HttpResponseMessage rootResponse = await client.GetAsync("/");
            Assert.IsTrue(rootResponse.StatusCode is HttpStatusCode.OK or HttpStatusCode.Found or HttpStatusCode.Redirect,
                $"Expected OK or redirect from /, got {rootResponse.StatusCode}.");
            if (rootResponse.Headers.Location is { } rootLocation)
                Assert.IsFalse(rootLocation.ToString().Contains("/setup", StringComparison.OrdinalIgnoreCase), $"Root redirected to /setup: {rootLocation}");

            // Visiting /setup must redirect to /Account/Login rather than allowing setup.
            HttpResponseMessage setupResponse = await client.GetAsync("/setup");
            Assert.IsTrue(setupResponse.StatusCode is HttpStatusCode.Found or HttpStatusCode.Redirect or HttpStatusCode.MovedPermanently,
                $"Expected redirect from /setup, got {setupResponse.StatusCode}.");
            Assert.IsNotNull(setupResponse.Headers.Location);
            StringAssert.Contains(setupResponse.Headers.Location.ToString(), "Account/Login");

            // External login POST must be rejected (503 or redirected back to /Account/Login by antiforgery), never issuing a challenge or auth cookie.
            using var externalContent = new FormUrlEncodedContent([new KeyValuePair<string, string>("provider", "Google")]);
            HttpResponseMessage externalResponse = await client.PostAsync("/Account/PerformExternalLogin", externalContent);
            Assert.IsTrue(
                externalResponse.StatusCode == HttpStatusCode.ServiceUnavailable
                || (externalResponse.StatusCode == HttpStatusCode.Found && externalResponse.Headers.Location?.ToString().Contains("Account/Login", StringComparison.OrdinalIgnoreCase) == true),
                $"Expected 503 or redirect to /Account/Login from /Account/PerformExternalLogin, got {externalResponse.StatusCode} ({externalResponse.Headers.Location}).");
        }
        finally
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
                await process.WaitForExitAsync();
            }
        }
    }

    private static int GetFreeTcpPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private sealed class EmptyHttpClientFactory : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new();
    }
}
