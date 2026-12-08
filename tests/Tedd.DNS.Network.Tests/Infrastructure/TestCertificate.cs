using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Tedd.DNS.Network.Tests.Infrastructure;

/// <summary>One self-signed server certificate for "localhost", 127.0.0.1, and ::1, shared by all TLS and HTTPS tests.</summary>
[TestClass]
public static class TestCertificate
{
    private static readonly Lazy<X509Certificate2> s_certificate = new(() =>
    {
        X509Certificate2 certificate = DnsCertificate.CreateSelfSigned("localhost", ipAddresses: [IPAddress.Loopback, IPAddress.IPv6Loopback]);
        // X509Certificate2 decodes its extensions on first use and without a lock. Several servers that start at the
        // same time with this instance would race there (Kestrel then reports that the certificate is not for server
        // authentication), so the decoding is done here, one time.
        foreach (X509Extension extension in certificate.Extensions)
        {
            if (extension is X509EnhancedKeyUsageExtension usage) _ = usage.EnhancedKeyUsages;
            else if (extension is X509KeyUsageExtension keyUsage) _ = keyUsage.KeyUsages;
            else if (extension is X509BasicConstraintsExtension constraints) _ = constraints.CertificateAuthority;
        }
        return certificate;
    });

    public static X509Certificate2 Instance => s_certificate.Value;

    /// <summary>
    /// A validation callback that trusts exactly the test certificate: the chain error of a self-signed certificate is
    /// accepted, a name mismatch is not, and the certificate must be the expected one.
    /// </summary>
    public static RemoteCertificateValidationCallback AcceptOnlyTestCertificate(Action<SslPolicyErrors>? observe = null)
    {
        string expected = Instance.GetCertHashString(HashAlgorithmName.SHA256);
        return (_, certificate, _, errors) =>
        {
            observe?.Invoke(errors);
            return certificate is not null
                   && (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == SslPolicyErrors.None
                   && certificate.GetCertHashString(HashAlgorithmName.SHA256) == expected;
        };
    }

    [AssemblyCleanup]
    public static void Cleanup()
    {
        if (s_certificate.IsValueCreated) s_certificate.Value.Dispose();
    }
}
