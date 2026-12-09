// @order 10000
// Built-in: answers from the local DNS records of the web interface (list "rt.records", one zone file line each).
// A CNAME record is followed inside the local records, and upstream if its target is not local.
public sealed class LocalRecords : DnsScript
{
    private IValueList _list = null!;
    private volatile Dictionary<string, DnsRecord[]> _records = new(StringComparer.OrdinalIgnoreCase);

    public override async ValueTask StartupAsync(CancellationToken cancellationToken)
    {
        _list = await Host.GetListAsync("rt.records", cancellationToken);
        Build();
    }

    public override ValueTask OnSyncAsync(DnsSyncEvent syncEvent, CancellationToken cancellationToken)
    {
        if (syncEvent.IsList("rt.records")) Build();
        return default;
    }

    private static string Key(DnsName name) => name.ToLowerInvariant().ToString(false);

    private void Build()
    {
        var parsed = new List<DnsRecord>();
        foreach (string line in _list.Values)
        {
            try
            {
                parsed.Add(DnsRecord.Parse(line, 300));
            }
            catch (Exception e) when (e is FormatException or DnsFormatException or ArgumentException)
            {
                Host.Trace($"The local record '{line}' is not valid: {e.Message}");
            }
        }
        _records = parsed.GroupBy(r => Key(r.Name), StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.ToArray(), StringComparer.OrdinalIgnoreCase);
    }

    public override ValueTask OnRequestAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
    {
        Dictionary<string, DnsRecord[]> records = _records;
        if (records.Count == 0 || !request.HasQuestion || request.QuestionClass != DnsClass.IN) return default;
        if (!records.GetAlternateLookup<ReadOnlySpan<char>>().TryGetValue(request.QuestionName, out DnsRecord[]? found)) return default;
        return AnswerAsync(request, response, records, found, cancellationToken);
    }

    private async ValueTask AnswerAsync(DnsScriptRequest request, DnsScriptResponse response, Dictionary<string, DnsRecord[]> records, DnsRecord[] found, CancellationToken cancellationToken)
    {
        DnsRecordType type = request.QuestionType;
        DnsMessage reply = DnsMessage.CreateResponse(request.Message);
        reply.IsAuthoritative = true;
        reply.RecursionAvailable = true;

        DnsRecord[]? current = found;
        for (int hop = 0; hop < 8 && current is not null; hop++)
        {
            DnsRecord? alias = type is DnsRecordType.CNAME or DnsRecordType.ANY ? null : Array.Find(current, r => r.Type == DnsRecordType.CNAME);
            if (alias is null)
            {
                foreach (DnsRecord record in current)
                    if (record.Type == type || type == DnsRecordType.ANY) reply.Answers.Add(record);
                break;
            }
            reply.Answers.Add(alias);
            DnsName target = ((NameRecordData)alias.Data).Target;
            if (records.TryGetValue(Key(target), out current)) continue;

            // The target is not local: the upstream servers give the rest of the chain.
            try
            {
                DnsMessage upstream = await Host.Client.QueryAsync(target, type, cancellationToken: cancellationToken);
                reply.Answers.AddRange(upstream.Answers);
                reply.IsAuthoritative = false;
            }
            catch (DnsClientException)
            {
                reply.ResponseCode = DnsResponseCode.ServerFailure;
            }
            break;
        }
        response.SetMessage(reply, DnsQueryStatus.Local);
    }
}
