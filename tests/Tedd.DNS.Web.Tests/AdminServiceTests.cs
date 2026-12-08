using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;

namespace Tedd.DNS.Web.Tests;

/// <summary>The administration services: users, the certificate, and the backup file.</summary>
[TestClass]
public sealed class AdminServiceTests
{
    // A test value only; no account outside the tests has it.
    private const string Password = "test-only-passphrase";

    /// <summary>The user services on an in-memory store, with the identity options of the web interface.</summary>
    private sealed class Users : IAsyncDisposable
    {
        private readonly ServiceProvider _provider;
        public MemoryIoModule Io { get; } = new();
        public UserDirectory Directory { get; }
        public UserManager<ApplicationUser> Manager { get; }
        public UserAdminService Admin { get; }

        public Users()
        {
            var services = new ServiceCollection();
            services.AddLogging();
            services.AddSingleton<IDnsIoModule>(Io);
            services.AddSingleton<IConfiguration>(new ConfigurationBuilder().Build());
            services.AddSingleton(provider => new StoreWatcher(Io, provider.GetRequiredService<IConfiguration>(), NullLogger<StoreWatcher>.Instance));
            services.AddSingleton<UserDirectory>();
            services.AddIdentityCore<ApplicationUser>(options =>
            {
                options.Password.RequiredLength = 10;
                options.Password.RequireDigit = false;
                options.Password.RequireLowercase = false;
                options.Password.RequireUppercase = false;
                options.Password.RequireNonAlphanumeric = false;
            }).AddUserStore<UserStore>();
            _provider = services.BuildServiceProvider();
            Directory = _provider.GetRequiredService<UserDirectory>();
            Manager = _provider.GetRequiredService<UserManager<ApplicationUser>>();
            Admin = new UserAdminService(Manager, Directory);
        }

        public async Task<ApplicationUser> CreateAsync(string name, string role = AppRoles.User, string? email = null)
        {
            IdentityResult result = await Admin.CreateAsync(new UserEdit { UserName = name, Role = role, Email = email }, Password);
            Assert.IsTrue(result.Succeeded, Text(result));
            return (await Manager.FindByNameAsync(name))!;
        }

        public async ValueTask DisposeAsync()
        {
            await _provider.DisposeAsync();
            await Io.DisposeAsync();
        }
    }

    private static string Text(IdentityResult result) => string.Join("; ", result.Errors.Select(e => e.Description));

    [TestMethod]
    public async Task UserIsCreatedWithNormalValuesAndCanSignInWithThePassword()
    {
        await using var users = new Users();
        IdentityResult result = await users.Admin.CreateAsync(new UserEdit
        {
            UserName = "  anna ",
            Email = " Anna@Example.org ",
            Role = AppRoles.User,
            RestrictToOwnData = true,
            OwnAddresses = [" 192.168.1.20 ", "192.168.1.20", "", "FD00::/64"],
        }, Password);
        Assert.IsTrue(result.Succeeded, Text(result));

        ApplicationUser user = (await users.Manager.FindByNameAsync("anna"))!;
        Assert.AreEqual("anna", user.UserName);
        Assert.AreEqual("Anna@Example.org", user.Email);
        Assert.IsTrue(user.EmailConfirmed, "There is no e-mail service; the account is ready at once.");
        Assert.IsTrue(user.RestrictToOwnData);
        CollectionAssert.AreEqual(new[] { "192.168.1.20", "fd00::/64" }, user.OwnAddresses);
        Assert.IsTrue(await users.Manager.CheckPasswordAsync(user, Password));
        Assert.IsFalse(await users.Manager.CheckPasswordAsync(user, Password + "x"));

        // The store has the user; a second directory on the same store reads it.
        var second = new UserDirectory(users.Io, new StoreWatcher(users.Io, new ConfigurationBuilder().Build(), NullLogger<StoreWatcher>.Instance));
        Assert.AreEqual(1, await second.CountAsync());
        Assert.IsNotNull(user.PasswordHash);
        Assert.DoesNotContain(Password, (await users.Io.GetValueAsync(UserDirectory.Store, user.Id))!, "The store has the hash, not the password.");
    }

    [TestMethod]
    public async Task InvalidUserValuesAreRefused()
    {
        await using var users = new Users();
        await users.CreateAsync("anna", email: "anna@example.org");

        async Task RefusedAsync(UserEdit edit, string? password, string expected)
        {
            IdentityResult result = await users.Admin.CreateAsync(edit, password);
            Assert.IsFalse(result.Succeeded);
            Assert.Contains(expected, Text(result));
        }

        await RefusedAsync(new UserEdit { UserName = "a" }, Password, "2 to 64");
        await RefusedAsync(new UserEdit { UserName = "ANNA" }, Password, "already taken");
        await RefusedAsync(new UserEdit { UserName = "bert", Role = "Owner" }, Password, "not a role");
        await RefusedAsync(new UserEdit { UserName = "bert", Email = "no address" }, Password, "not an e-mail address");
        await RefusedAsync(new UserEdit { UserName = "bert", Email = "ANNA@example.org" }, Password, "Another user");
        await RefusedAsync(new UserEdit { UserName = "bert", OwnAddresses = ["192.168.1.300"] }, Password, "192.168.1.300");
        await RefusedAsync(new UserEdit { UserName = "bert" }, "short", "at least 10");
        Assert.AreEqual(1, await users.Directory.CountAsync(), "A refused user is not stored.");

        // Without a password the user exists, but no password matches.
        IdentityResult external = await users.Admin.CreateAsync(new UserEdit { UserName = "carl" }, null);
        Assert.IsTrue(external.Succeeded, Text(external));
        ApplicationUser carl = (await users.Manager.FindByNameAsync("carl"))!;
        Assert.IsFalse(await users.Manager.HasPasswordAsync(carl));
        Assert.IsFalse(await users.Manager.CheckPasswordAsync(carl, ""));
    }

    [TestMethod]
    public async Task TheLastAdministratorAndTheOwnAccountAreProtected()
    {
        await using var users = new Users();
        ApplicationUser admin = await users.CreateAsync("admin", AppRoles.Admin);
        ApplicationUser anna = await users.CreateAsync("anna");

        var demote = new UserEdit { UserName = "admin", Role = AppRoles.User };
        Assert.Contains("your own account", Text(await users.Admin.UpdateAsync(admin.Id, demote, admin.Id)));
        Assert.Contains("last administrator", Text(await users.Admin.UpdateAsync(admin.Id, demote, anna.Id)));
        Assert.Contains("your own account", Text(await users.Admin.DeleteAsync(admin.Id, admin.Id)));
        Assert.Contains("last administrator", Text(await users.Admin.DeleteAsync(admin.Id, anna.Id)));
        Assert.AreEqual(AppRoles.Admin, (await users.Manager.FindByIdAsync(admin.Id))!.Role);

        // With a second administrator the first one can go.
        Assert.IsTrue((await users.Admin.UpdateAsync(anna.Id, new UserEdit { UserName = "anna", Role = AppRoles.Admin }, admin.Id)).Succeeded);
        Assert.IsTrue((await users.Admin.UpdateAsync(admin.Id, demote, anna.Id)).Succeeded);
        Assert.AreEqual(AppRoles.User, (await users.Manager.FindByIdAsync(admin.Id))!.Role);
        Assert.IsTrue((await users.Admin.DeleteAsync(admin.Id, anna.Id)).Succeeded);
        Assert.IsNull(await users.Manager.FindByIdAsync(admin.Id));
        Assert.IsTrue((await users.Admin.DeleteAsync(admin.Id, anna.Id)).Succeeded, "A user that is gone already is not an error.");
        Assert.IsFalse((await users.Admin.UpdateAsync(admin.Id, demote, anna.Id)).Succeeded);
    }

    [TestMethod]
    public async Task AChangeOfPermissionsEndsTheSessionsAndOtherChangesDoNot()
    {
        await using var users = new Users();
        await users.CreateAsync("admin", AppRoles.Admin);
        ApplicationUser anna = await users.CreateAsync("anna");
        string? stamp = anna.SecurityStamp;
        Assert.IsNotNull(stamp);

        // The sign-in cookie is valid as long as the security stamp is the same.
        UserEdit edit = UserEdit.From(anna);
        edit.IncludeBrowserAddress = anna.IncludeBrowserAddress;
        Assert.IsTrue((await users.Admin.UpdateAsync(anna.Id, edit, null)).Succeeded);
        anna = (await users.Manager.FindByIdAsync(anna.Id))!;
        Assert.AreEqual(stamp, anna.SecurityStamp, "A save without a change of the permissions keeps the sessions.");

        // ASP.NET Core Identity ends the sessions for a new e-mail address, because the address can identify the user at an external sign-in.
        edit.Email = "anna@example.org";
        Assert.IsTrue((await users.Admin.UpdateAsync(anna.Id, edit, null)).Succeeded);
        anna = (await users.Manager.FindByIdAsync(anna.Id))!;
        Assert.AreEqual("anna@example.org", anna.Email);
        Assert.IsTrue(anna.EmailConfirmed);
        Assert.AreNotEqual(stamp, anna.SecurityStamp);
        stamp = anna.SecurityStamp;

        edit.RestrictToOwnData = true;
        edit.OwnAddresses = ["10.0.0.0/8"];
        Assert.IsTrue((await users.Admin.UpdateAsync(anna.Id, edit, null)).Succeeded);
        anna = (await users.Manager.FindByIdAsync(anna.Id))!;
        Assert.AreNotEqual(stamp, anna.SecurityStamp);
        Assert.IsTrue(anna.RestrictToOwnData);
        stamp = anna.SecurityStamp;

        // An administrator sees all data; the restriction does not stay on the account.
        edit.Role = AppRoles.Admin;
        Assert.IsTrue((await users.Admin.UpdateAsync(anna.Id, edit, null)).Succeeded);
        anna = (await users.Manager.FindByIdAsync(anna.Id))!;
        Assert.AreNotEqual(stamp, anna.SecurityStamp);
        Assert.IsFalse(anna.RestrictToOwnData);
        Assert.IsTrue(UserScope.For(anna, "203.0.113.9").IsAdmin);

        edit.UserName = "anna-2";
        Assert.IsTrue((await users.Admin.UpdateAsync(anna.Id, edit, null)).Succeeded);
        Assert.IsNull(await users.Manager.FindByNameAsync("anna"));
        Assert.IsNotNull(await users.Manager.FindByNameAsync("ANNA-2"));
    }

    [TestMethod]
    public async Task PasswordResetLockoutAndSecondFactor()
    {
        await using var users = new Users();
        ApplicationUser anna = await users.CreateAsync("anna");

        Assert.Contains("at least 10", Text(await users.Admin.SetPasswordAsync(anna.Id, "short")));
        Assert.IsTrue(await users.Manager.CheckPasswordAsync((await users.Manager.FindByIdAsync(anna.Id))!, Password), "A refused password changes nothing.");

        // A locked account with a second factor.
        anna = (await users.Manager.FindByIdAsync(anna.Id))!;
        await users.Manager.SetLockoutEnabledAsync(anna, true);
        await users.Manager.SetLockoutEndDateAsync(anna, DateTimeOffset.UtcNow.AddHours(1));
        await users.Manager.ResetAuthenticatorKeyAsync(anna);
        await users.Manager.SetTwoFactorEnabledAsync(anna, true);
        anna = (await users.Manager.FindByIdAsync(anna.Id))!;
        Assert.IsTrue(await users.Manager.IsLockedOutAsync(anna));
        string? key = anna.AuthenticatorKey;
        Assert.IsNotNull(key);

        Assert.IsTrue((await users.Admin.UnlockAsync(anna.Id)).Succeeded);
        Assert.IsFalse(await users.Manager.IsLockedOutAsync((await users.Manager.FindByIdAsync(anna.Id))!));

        Assert.IsTrue((await users.Admin.ResetTwoFactorAsync(anna.Id)).Succeeded);
        anna = (await users.Manager.FindByIdAsync(anna.Id))!;
        Assert.IsFalse(anna.TwoFactorEnabled);
        Assert.AreNotEqual(key, anna.AuthenticatorKey, "The old authenticator key has no value any more.");

        const string next = "another-test-passphrase";
        Assert.IsTrue((await users.Admin.SetPasswordAsync(anna.Id, next)).Succeeded);
        anna = (await users.Manager.FindByIdAsync(anna.Id))!;
        Assert.IsTrue(await users.Manager.CheckPasswordAsync(anna, next));
        Assert.IsFalse(await users.Manager.CheckPasswordAsync(anna, Password));
        Assert.IsFalse((await users.Admin.SetPasswordAsync("no-such-user", next)).Succeeded);
    }

    [TestMethod]
    public async Task AnEmailAddressOfTwoUsersFindsNoUser()
    {
        await using var users = new Users();
        ApplicationUser anna = await users.CreateAsync("anna", email: "shared@example.org");
        ApplicationUser bert = await users.CreateAsync("bert");
        Assert.AreEqual(anna.Id, (await users.Manager.FindByEmailAsync("SHARED@example.org"))!.Id);

        // The administration refuses a second user with the address, so the test writes the store directly.
        bert.Email = "shared@example.org";
        bert.NormalizedEmail = users.Manager.NormalizeEmail(bert.Email);
        Assert.IsTrue(await users.Directory.SaveAsync(bert, null));
        Assert.IsNull(await users.Manager.FindByEmailAsync("shared@example.org"), "The external sign-in must not pick one of two accounts.");

        // A save with an old stamp is a conflict.
        ApplicationUser first = (await users.Directory.FindAsync(u => u.Id == anna.Id))!;
        ApplicationUser second = (await users.Directory.FindAsync(u => u.Id == anna.Id))!;
        string? stamp = first.ConcurrencyStamp;
        first.Role = AppRoles.Admin;
        Assert.IsTrue(await users.Directory.SaveAsync(first, stamp));
        second.Role = AppRoles.User;
        Assert.IsFalse(await users.Directory.SaveAsync(second, stamp));
        Assert.AreEqual(AppRoles.Admin, (await users.Directory.FindAsync(u => u.Id == anna.Id))!.Role);
    }

    [TestMethod]
    public async Task CertificateIsCreatedImportedAndDescribed()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        var service = new CertificateService(host.Io, host.Host);

        CertificateInfo created = await service.CreateSelfSignedAsync(["dns.home.lan", "192.168.1.2", " "]);
        Assert.IsTrue(created.IsSelfSigned);
        Assert.IsFalse(created.IsExpired);
        Assert.Contains("dns.home.lan", created.Names);
        Assert.Contains("localhost", created.Names);
        Assert.Contains("192.168.1.2", created.Names);
        Assert.Contains("127.0.0.1", created.Names);
        Assert.AreEqual(created.Thumbprint, (await service.GetAsync())!.Thumbprint);
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => service.CreateSelfSignedAsync(["bad name"]));

        // A PKCS #12 file with a password replaces it; a wrong password or other data changes nothing.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=imported.example", key, HashAlgorithmName.SHA256);
        using X509Certificate2 imported = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        byte[] file = imported.Export(X509ContentType.Pfx, Password);
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => service.ImportAsync(file, "wrong"));
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => service.ImportAsync([1, 2, 3], null));
        Assert.AreEqual(created.Thumbprint, (await service.GetAsync())!.Thumbprint);

        CertificateInfo info = await service.ImportAsync(file, Password);
        Assert.AreEqual(imported.Thumbprint, info.Thumbprint);
        Assert.AreEqual("CN=imported.example", info.Subject);
        Assert.AreEqual(imported.Thumbprint, (await service.GetAsync())!.Thumbprint);

        // A certificate without its private key is of no use to a server.
        using X509Certificate2 publicOnly = X509CertificateLoader.LoadCertificate(imported.Export(X509ContentType.Cert));
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => service.ImportAsync(publicOnly.Export(X509ContentType.Pfx), null));
    }

    [TestMethod]
    public void OwnSessionKeeperAcceptsOnlyTheSessionAndTheStampOfTheChange()
    {
        static System.Security.Claims.ClaimsPrincipal Session(string? id) => new(new System.Security.Claims.ClaimsIdentity(
            id is null ? [] : [new System.Security.Claims.Claim(OwnSessionKeeper.SessionClaimType, id)], "test"));

        var keeper = new OwnSessionKeeper();
        System.Security.Claims.ClaimsPrincipal acting = Session("session-a"), other = Session("session-b"), old = Session(null);
        Assert.IsFalse(keeper.IsKept(acting, "user-1", "stamp-2"));

        keeper.Keep(acting, "user-1", "stamp-2");
        Assert.IsTrue(keeper.IsKept(acting, "user-1", "stamp-2"));
        // Another session of the same account ends, as a new password must do.
        Assert.IsFalse(keeper.IsKept(other, "user-1", "stamp-2"));
        // A later change by another person gives a new stamp, and that ends the kept session too.
        Assert.IsFalse(keeper.IsKept(acting, "user-1", "stamp-3"));
        Assert.IsFalse(keeper.IsKept(acting, "user-2", "stamp-2"));

        // A sign-in from before this function has no session identifier, and an account without a stamp cannot be kept.
        keeper.Keep(old, "user-1", "stamp-2");
        Assert.IsFalse(keeper.IsKept(old, "user-1", "stamp-2"));
        keeper.Keep(other, "user-1", null);
        Assert.IsFalse(keeper.IsKept(other, "user-1", null));
    }

    [TestMethod]
    public async Task CertificateImportKeepsTheIntermediateCertificatesOfTheFile()
    {
        await using WebTestHost host = await WebTestHost.StartAsync();
        var service = new CertificateService(host.Io, host.Host);

        // A certificate authority and a server certificate that it issued, as a file from a certificate authority has them.
        using var authorityKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var authorityRequest = new CertificateRequest("CN=Test Issuing Authority", authorityKey, HashAlgorithmName.SHA256);
        authorityRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        using X509Certificate2 authority = authorityRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(60));
        using var serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var serverRequest = new CertificateRequest("CN=dns.example", serverKey, HashAlgorithmName.SHA256);
        using X509Certificate2 issued = serverRequest.Create(authority, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30), [1, 2, 3, 4]);
        using X509Certificate2 server = issued.CopyWithPrivateKey(serverKey);
        using X509Certificate2 authorityPublic = X509CertificateLoader.LoadCertificate(authority.Export(X509ContentType.Cert));

        // The issuer is first in the file: the server certificate is the one with the private key, not the first one.
        byte[] file = new X509Certificate2Collection { authorityPublic, server }.Export(X509ContentType.Pkcs12, Password)!;
        CertificateInfo info = await service.ImportAsync(file, Password);
        Assert.AreEqual(server.Thumbprint, info.Thumbprint);
        Assert.AreEqual("CN=Test Issuing Authority", info.Issuer);
        Assert.IsFalse(info.IsSelfSigned);
        Assert.AreEqual(1, info.Intermediates);
        Assert.AreEqual(1, (await service.GetAsync())!.Intermediates);

        // The stored value gives a server the certificate with its key and the certificate of the issuer.
        string stored = (await host.Io.GetConfigAsync())[DnsConfigKeys.Certificate];
        using X509Certificate2 loaded = DnsCertificate.LoadPkcs12(Convert.FromBase64String(stored), null, out X509Certificate2Collection chain);
        try
        {
            Assert.AreEqual(server.Thumbprint, loaded.Thumbprint);
            Assert.IsTrue(loaded.HasPrivateKey);
            Assert.HasCount(1, chain);
            Assert.AreEqual(authority.Thumbprint, chain[0].Thumbprint);
            Assert.IsFalse(chain[0].HasPrivateKey);
            DnsListenEndpoint[] endpoints = DnsListenEndpoint.Parse("tls://127.0.0.1:8853", loaded, chain);
            Assert.AreSame(chain, endpoints[0].CertificateChain);
            Assert.IsNull(DnsListenEndpoint.Parse("127.0.0.1:5353", loaded, chain)[0].CertificateChain);
        }
        finally
        {
            foreach (X509Certificate2 other in chain) other.Dispose();
        }

        // PEM files, as a certificate authority gives them: the server certificate first, then its chain.
        string directory = Path.Combine(AppContext.BaseDirectory, "pem-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            string certificatePath = Path.Combine(directory, "fullchain.pem"), keyPath = Path.Combine(directory, "privkey.pem");
            await File.WriteAllTextAsync(certificatePath, server.ExportCertificatePem() + Environment.NewLine + authority.ExportCertificatePem() + Environment.NewLine);
            await File.WriteAllTextAsync(keyPath, serverKey.ExportPkcs8PrivateKeyPem());
            using X509Certificate2 fromPem = DnsCertificate.LoadPem(certificatePath, keyPath, out X509Certificate2Collection pemChain);
            Assert.AreEqual(server.Thumbprint, fromPem.Thumbprint);
            Assert.IsTrue(fromPem.HasPrivateKey);
            Assert.HasCount(1, pemChain);
            Assert.AreEqual(authority.Thumbprint, pemChain[0].Thumbprint);
            pemChain[0].Dispose();
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }

        // A new self-signed certificate has no chain.
        Assert.AreEqual(0, (await service.CreateSelfSignedAsync(["dns.home.lan"])).Intermediates);
    }

    [TestMethod]
    public async Task BackupMovesTheAdministratorDataToAnotherInstallationWithoutSecrets()
    {
        const string script = """
            public sealed class Custom : DnsScript
            {
                public override ValueTask OnRequestAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken) => default;
            }
            """;
        string json;
        await using (WebTestHost source = await WebTestHost.StartAsync())
        {
            var group = new DnsGroup { Name = "Children", Description = "Tablets" };
            await source.Data.Groups.SaveAsync(group);
            await source.Data.Clients.SaveAsync(new DnsClientEntry { Address = "192.168.1.50", GroupIds = [group.Id] });
            await source.AddRuleAsync("ads.example");
            await source.AddRuleAsync("games.example", DomainKind.Deny, DomainMatch.Exact, group.Id);
            await source.Data.Lists.SaveAsync(new SubscribedList { Address = "https://lists.example/hosts.txt", EntryCount = 1234, Status = "ok", LastUpdated = DateTimeOffset.UtcNow });
            await source.Data.Records.SaveAsync(new LocalRecord { Name = "nas.home.lan", Type = "A", Value = "192.168.1.10" });
            await source.Data.Zones.SaveAsync(new LocalZone { Name = "backup.test", Text = "@ 60 IN SOA ns hostmaster 1 60 60 60 60\nwww 60 IN A 192.0.2.7\n" });
            await source.Settings.SetAsync(UiConfigKeys.BlockingMode, "nxdomain");
            await source.Settings.SetAsync(UiConfigKeys.ZonePaths, "/zones/of/the/source");
            await source.Settings.SetSecretAsync(UiConfigKeys.GoogleClientSecret, "not-for-the-file");
            await source.Settings.SetAsync(UiConfigKeys.GoogleClientId, "client-id");
            await source.Scripts.SaveAsync("custom", script, enabled: false, order: 250);
            await source.Scripts.SetEnabledAsync("builtin.ratelimit", false);

            json = await new BackupService(source.Io, source.Data, source.Host).ExportAsync();
        }
        Assert.DoesNotContain("not-for-the-file", json);
        Assert.DoesNotContain("sso.", json, "No sign-in setting is in the file.");
        Assert.DoesNotContain("server.certificate", json);
        Assert.DoesNotContain("builtin.blocking", json, "The built-in scripts are part of the product, not of the file.");

        BackupService.BackupFile file = BackupService.Read(json);
        Assert.AreEqual("nxdomain", file.Settings[UiConfigKeys.BlockingMode]);
        Assert.AreEqual("/zones/of/the/source", file.Settings[UiConfigKeys.ZonePaths], "The paths of the zone files are a setting of the DNS server.");
        Assert.HasCount(1, file.Scripts);
        CollectionAssert.AreEqual(new[] { "builtin.ratelimit" }, file.DisabledBuiltIns);

        await using WebTestHost target = await WebTestHost.StartAsync();
        // Data that is not in the file goes away at the import.
        await target.AddRuleAsync("old.example");
        await target.Settings.SetAsync(UiConfigKeys.BlockingTtl, "77");
        await target.Settings.SetAsync(UiConfigKeys.GoogleClientId, "stays");
        var backup = new BackupService(target.Io, target.Data, target.Host);
        BackupService.ImportResult result = await backup.ImportAsync(file);
        Assert.AreEqual(2, result.Domains);
        Assert.AreEqual(1, result.Lists);
        Assert.AreEqual(1, result.Records);
        Assert.AreEqual(1, result.Zones);
        Assert.AreEqual(1, result.Scripts);

        CollectionAssert.AreEquivalent(new[] { "ads.example", "games.example" }, (await target.Data.Domains.GetAllAsync()).Select(d => d.Domain).ToArray());
        Assert.Contains("Children", (await target.Data.GetGroupsAsync()).Select(g => g.Name).ToArray());
        SubscribedList list = (await target.Data.Lists.GetAllAsync()).Single();
        Assert.AreEqual(0, list.EntryCount, "The domains of a list are not in the file.");
        Assert.IsNull(list.LastUpdated);
        IReadOnlyDictionary<string, string> config = await target.Io.GetConfigAsync();
        Assert.AreEqual("nxdomain", config[UiConfigKeys.BlockingMode]);
        Assert.IsFalse(config.ContainsKey(UiConfigKeys.BlockingTtl), "An exported setting that the file does not have is removed.");
        Assert.AreEqual("stays", config[UiConfigKeys.GoogleClientId], "The sign-in settings of the target stay.");
        IReadOnlyList<DnsScriptSource> scripts = await target.Io.GetScriptsAsync();
        DnsScriptSource custom = scripts.Single(s => s.Name == "custom");
        Assert.IsFalse(custom.Enabled);
        Assert.AreEqual(250, custom.Order);
        Assert.IsFalse(scripts.Single(s => s.Name == "builtin.ratelimit").Enabled);
        Assert.IsTrue(scripts.Single(s => s.Name == "builtin.blocking").Enabled);

        // The import made the runtime stores: the rules work at once.
        Assert.AreEqual(DnsResponseCode.NameError, (await target.AskAsync("ads.example"))!.ResponseCode, "The imported blocking mode is in use.");
        Assert.AreEqual("192.168.1.10", await target.AddressAsync("nas.home.lan"));
        Assert.AreEqual("192.0.2.7", await target.AddressAsync("www.backup.test"), "The imported zone is served.");

        // A bad file changes nothing.
        Assert.ThrowsExactly<InvalidOperationException>(() => BackupService.Read("not json"));
        Assert.ThrowsExactly<InvalidOperationException>(() => BackupService.Read("""{"Product":"Other","Version":1}"""));
        Assert.ThrowsExactly<InvalidOperationException>(() => BackupService.Read("""{"Product":"Tedd.DNS","Version":99}"""));
        Assert.ThrowsExactly<InvalidOperationException>(() => BackupService.Read("{}"), "An object without the product name is not a backup file.");
        Assert.ThrowsExactly<InvalidOperationException>(() => BackupService.Read("""{"Product":"Tedd.DNS","Version":1,"Domains":[null]}"""));
        Assert.IsEmpty(BackupService.Read("""{"Product":"Tedd.DNS","Version":1,"Groups":null}""").Groups);
        Assert.IsEmpty(BackupService.Read("""{"Product":"Tedd.DNS","Version":1}""").Zones, "A file of a version without zones has none.");
        Assert.ThrowsExactly<InvalidOperationException>(() => BackupService.Read("""{"Product":"Tedd.DNS","Version":1,"Zones":[{"Id":"a","Name":"a.test","Text":null}]}"""));
        BackupService.BackupFile bad = BackupService.Read(json);
        bad.Domains.Clear();
        bad.Settings["sso.google.clientSecret"] = "x";
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => backup.ImportAsync(bad));
        bad.Settings.Remove("sso.google.clientSecret");
        bad.Scripts.Add(new BackupService.BackupScript("builtin.evil", script, true, 1));
        await Assert.ThrowsExactlyAsync<InvalidOperationException>(() => backup.ImportAsync(bad));
        Assert.HasCount(2, await target.Data.Domains.GetAllAsync());
    }
}
