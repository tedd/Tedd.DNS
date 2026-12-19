namespace Tedd.DNS.Client;

/// <summary>
/// A DNSSEC-validating layer over a resolver, usually a <see cref="RecursiveDnsClient"/>. Each query goes to the
/// resolver with the DO and CD bits; <see cref="DnssecValidator"/> builds the chain of trust from the root trust anchors
/// with DS and DNSKEY queries through the same resolver.
/// </summary>
/// <remarks>
/// <list type="bullet">
/// <item>Secure: the response has the AD bit if the request has the DO or the AD bit.</item>
/// <item>Insecure (an unsigned zone): the response without the AD bit.</item>
/// <item>Bogus or indeterminate: SERVFAIL with an Extended DNS Error (RFC 8914) that gives the reason.</item>
/// <item>A request with the CD bit gets the response without validation.</item>
/// <item>A request without the DO bit gets the response without RRSIG, NSEC, and NSEC3 records.</item>
/// </list>
/// </remarks>
public sealed class ValidatingDnsClient : IDnsClient
{
    /// <summary>Extended DNS Error 6: DNSSEC Bogus.</summary>
    public const ushort ExtendedErrorBogus = 6;
    /// <summary>Extended DNS Error 5: DNSSEC Indeterminate.</summary>
    public const ushort ExtendedErrorIndeterminate = 5;

    private readonly IDnsClient _resolver;
    private readonly bool _ownsResolver;
    private long _secure, _insecure, _bogus, _indeterminate;

    /// <param name="resolver">The resolver. It must return the DNSSEC records for a query with the DO bit.</param>
    /// <param name="rootTrustAnchors">DS records for the root zone, or null for <see cref="DnssecValidator.RootTrustAnchors"/>.</param>
    /// <param name="ownsResolver">Dispose <paramref name="resolver"/> together with this client.</param>
    public ValidatingDnsClient(IDnsClient resolver, IEnumerable<DsRecordData>? rootTrustAnchors = null, bool ownsResolver = false)
    {
        _resolver = resolver ?? throw new ArgumentNullException(nameof(resolver));
        _ownsResolver = ownsResolver;
        Validator = new DnssecValidator(resolver, rootTrustAnchors);
    }

    /// <summary>The validator. Its key cache holds the validated DNSKEY sets.</summary>
    public DnssecValidator Validator { get; }

    public long SecureCount => Interlocked.Read(ref _secure);
    public long InsecureCount => Interlocked.Read(ref _insecure);
    public long BogusCount => Interlocked.Read(ref _bogus);
    public long IndeterminateCount => Interlocked.Read(ref _indeterminate);

    /// <summary>Resolves a question and validates the response, whatever the result. For scripts that decide per answer.</summary>
    [System.Runtime.CompilerServices.AsyncMethodBuilder(typeof(System.Runtime.CompilerServices.PoolingAsyncValueTaskMethodBuilder<>))]
    public async ValueTask<DnssecResult> ResolveAsync(DnsName name, DnsRecordType type, CancellationToken cancellationToken = default)
    {
        DnssecResult result = await Validator.QueryAsync(name, type, cancellationToken).ConfigureAwait(false);
        Count(result.Status);
        return result;
    }

    [System.Runtime.CompilerServices.AsyncMethodBuilder(typeof(System.Runtime.CompilerServices.PoolingAsyncValueTaskMethodBuilder<>))]
    public async ValueTask<int> QueryAsync(ReadOnlyMemory<byte> query, Memory<byte> responseBuffer, CancellationToken cancellationToken = default)
    {
        if (!DnsMessage.TryParse(query.Span, out DnsMessage? request) || request.Questions.Count != 1 || request.OpCode != DnsOpCode.Query || request.CheckingDisabled)
            return await _resolver.QueryAsync(query, responseBuffer, cancellationToken).ConfigureAwait(false);

        DnsQuestion question = request.Questions[0];
        bool dnssecOk = request.Edns?.DnssecOk == true;
        DnsMessage inner = DnsMessage.CreateQuery(question.Name, question.Type, question.Class, edns: true, dnssecOk: true);
        inner.CheckingDisabled = true;
        DnsMessage response = await _resolver.QueryAsync(inner, cancellationToken).ConfigureAwait(false);
        DnssecResult result = response.ResponseCode is DnsResponseCode.NoError or DnsResponseCode.NameError
            ? await Validator.ValidateAsync(response, cancellationToken).ConfigureAwait(false)
            : new DnssecResult(response, DnssecStatus.Indeterminate, null);
        Count(result.Status);
        return CreateResponse(request, result).Write(responseBuffer.Span);
    }

    private void Count(DnssecStatus status)
    {
        switch (status)
        {
            case DnssecStatus.Secure: Interlocked.Increment(ref _secure); break;
            case DnssecStatus.Insecure: Interlocked.Increment(ref _insecure); break;
            case DnssecStatus.Bogus: Interlocked.Increment(ref _bogus); break;
            default: Interlocked.Increment(ref _indeterminate); break;
        }
    }

    /// <summary>The response to a request for a validation result: the answer with the AD bit, or SERVFAIL with the reason.</summary>
    public static DnsMessage CreateResponse(DnsMessage request, DnssecResult result)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(result);
        DnsMessage source = result.Response;
        bool dnssecOk = request.Edns?.DnssecOk == true;
        var response = new DnsMessage
        {
            Id = request.Id,
            IsResponse = true,
            OpCode = request.OpCode,
            RecursionDesired = request.RecursionDesired,
            RecursionAvailable = true,
            CheckingDisabled = request.CheckingDisabled,
        };
        response.Questions.AddRange(request.Questions);
        if (request.Edns is not null) response.Edns = new DnsEdns { DnssecOk = dnssecOk };

        bool failed = result.Status is DnssecStatus.Bogus || result.Status is DnssecStatus.Indeterminate && source.ResponseCode is DnsResponseCode.NoError or DnsResponseCode.NameError;
        if (failed || source.ResponseCode is not (DnsResponseCode.NoError or DnsResponseCode.NameError))
        {
            response.ResponseCode = DnsResponseCode.ServerFailure;
            if (failed && response.Edns is { } edns)
            {
                string text = result.Reason ?? (result.Status == DnssecStatus.Bogus ? "DNSSEC validation failed." : "The DNSSEC records could not be obtained.");
                edns.Options.Add(EdnsOption.ExtendedError(result.Status == DnssecStatus.Bogus ? ExtendedErrorBogus : ExtendedErrorIndeterminate, text.Length > 200 ? text[..200] : text));
            }
            return response;
        }
        response.ResponseCode = source.ResponseCode;
        response.AuthenticData = result.Status == DnssecStatus.Secure && (dnssecOk || request.AuthenticData);
        DnsRecordType type = request.Questions[0].Type;
        if (dnssecOk)
        {
            response.Answers.AddRange(source.Answers);
            response.Authorities.AddRange(source.Authorities);
        }
        else
        {
            for (int i = 0; i < source.Answers.Count; i++)
            {
                DnsRecord r = source.Answers[i];
                if (!IsDnssecType(r.Type) || r.Type == type) response.Answers.Add(r);
            }
            for (int i = 0; i < source.Authorities.Count; i++)
            {
                DnsRecord r = source.Authorities[i];
                if (!IsDnssecType(r.Type)) response.Authorities.Add(r);
            }
        }
        return response;
    }

    private static bool IsDnssecType(DnsRecordType type) => type is DnsRecordType.RRSIG or DnsRecordType.NSEC or DnsRecordType.NSEC3;

    public async ValueTask DisposeAsync()
    {
        if (_ownsResolver) await _resolver.DisposeAsync().ConfigureAwait(false);
    }
}
