// @order 10000
// Built-in: answers from the local DNS records of the web interface (list "rt.records", one zone file line each).
// A CNAME record is followed inside the local records, and upstream if its target is not local.
//
// The records come from the page Local DNS of the web interface. Each line has the form of a line of a zone file, for
// example "nas.home.lan 300 IN A 192.168.1.10". A line without a TTL gets 300 seconds. A line that is not valid is
// skipped and written to the trace of the script.
//
// Settings (page Local DNS of the web interface):
//   local.autoReverse  "true" or "false" (default): answer reverse lookups (PTR) automatically for local A and AAAA
//                      records that have no explicit PTR or CNAME record for that address.
//
// The answer of this script is authoritative and has the status "Local" in the query log. A name without local records
// goes on to the next script; a name with local records but none of the asked type gets an empty answer.
// The script runs before the zones (order 12000) and the blocking (order 20000), so a local record is never blocked.
public sealed class LocalRecords : DnsScript
{
    private IValueList _list = null!;
    // Name in lower case without the last period → the records of the name. Build replaces the whole table, so a
    // request always sees a complete set of records.
    private volatile Dictionary<string, DnsRecord[]> _records = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Runs one time when the script is loaded: opens the list of the records and builds the table.</summary>
    public override async ValueTask StartupAsync(CancellationToken cancellationToken)
    {
        _list = await Host.GetListAsync("rt.records", cancellationToken);
        Build();
    }

    /// <summary>Runs when data changes. The table is built again when the list of the records or the settings changed.</summary>
    public override ValueTask OnSyncAsync(DnsSyncEvent syncEvent, CancellationToken cancellationToken)
    {
        if (syncEvent.IsList("rt.records") || syncEvent.Token == "config") Build();
        return default;
    }

    /// <summary>The key of a name in the table: lower case, without the last period. DnsScriptRequest.QuestionName has the same form.</summary>
    private static string Key(DnsName name) => name.ToLowerInvariant().ToString(false);

    /// <summary>Parses each line of the list and groups the records by name.</summary>
    private void Build()
    {
        var parsed = new List<DnsRecord>();
        foreach (string line in _list.Values)
        {
            try
            {
                // 300: the TTL of a line that has none.
                parsed.Add(DnsRecord.Parse(line, 300));
            }
            catch (Exception e) when (e is FormatException or DnsFormatException or ArgumentException)
            {
                Host.Trace($"The local record '{line}' is not valid: {e.Message}");
            }
        }
        if (Host.Config.GetBoolean("local.autoReverse", false))
        {
            var explicitReverse = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (DnsRecord record in parsed)
                if (record.Type is DnsRecordType.PTR or DnsRecordType.CNAME) explicitReverse.Add(Key(record.Name));

            var seen = new HashSet<(string Reverse, string Target)>();
            int explicitCount = parsed.Count;
            for (int i = 0; i < explicitCount; i++)
            {
                DnsRecord record = parsed[i];
                IPAddress? address = record.Data switch
                {
                    ARecordData a4 => a4.Address,
                    AaaaRecordData a6 => a6.Address,
                    _ => null,
                };
                if (address is null) continue;
                DnsName reverseName = DnsClientExtensions.GetReverseName(address);
                string reverseKey = Key(reverseName);
                if (explicitReverse.Contains(reverseKey)) continue;
                if (!seen.Add((reverseKey, Key(record.Name)))) continue;
                parsed.Add(new DnsRecord(reverseName, record.Ttl, new NameRecordData(DnsRecordType.PTR, record.Name)));
            }
        }
        _records = parsed.GroupBy(r => Key(r.Name), StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.ToArray(), StringComparer.OrdinalIgnoreCase);
    }

    /// <summary>Runs for each request. A name without local records goes on to the next script.</summary>
    public override ValueTask OnRequestAsync(DnsScriptRequest request, DnsScriptResponse response, CancellationToken cancellationToken)
    {
        // One read of the field: a Build at the same time does not change the table that this request uses.
        Dictionary<string, DnsRecord[]> records = _records;
        if (records.Count == 0 || !request.HasQuestion || request.QuestionClass != DnsClass.IN) return default;
        // The alternate lookup finds the name without a new string for each request.
        if (!records.GetAlternateLookup<ReadOnlySpan<char>>().TryGetValue(request.QuestionName, out DnsRecord[]? found)) return default;
        return AnswerAsync(request, response, records, found, cancellationToken);
    }

    /// <summary>Makes the answer from the records of the name synchronously when local; only awaits upstream for external CNAME targets.</summary>
    private ValueTask AnswerAsync(DnsScriptRequest request, DnsScriptResponse response, Dictionary<string, DnsRecord[]> records, DnsRecord[] found, CancellationToken cancellationToken)
    {
        DnsRecordType type = request.QuestionType;
        DnsMessage reply = DnsMessage.CreateResponse(request.Message);
        reply.IsAuthoritative = true;
        reply.RecursionAvailable = true;

        var lookup = records.GetAlternateLookup<ReadOnlySpan<char>>();
        Span<char> targetBuf = stackalloc char[DnsNameWire.MaxPresentationLength];

        // At most 8 CNAME records in a chain, so that a loop (a CNAME to a CNAME to the first name) ends.
        DnsRecord[]? current = found;
        for (int hop = 0; hop < 8 && current is not null; hop++)
        {
            // A question for the CNAME record itself, or for all types (ANY), gets the records as they are: no follow.
            DnsRecord? alias = type is DnsRecordType.CNAME or DnsRecordType.ANY ? null : Array.Find(current, r => r.Type == DnsRecordType.CNAME);
            if (alias is null)
            {
                // The records of the asked type. None: an empty answer with NOERROR.
                foreach (DnsRecord record in current)
                    if (record.Type == type || type == DnsRecordType.ANY) reply.Answers.Add(record);
                break;
            }
            // Put the CNAME record in the answer, then continue with the records of its target.
            reply.Answers.Add(alias);
            DnsName target = ((NameRecordData)alias.Data).Target;
            if (DnsNameWire.TryFormat(target.Wire, targetBuf, out int written, false)
                && lookup.TryGetValue(targetBuf[..written], out current))
            {
                continue;
            }

            // The target is not local: chase the rest of the chain asynchronously upstream.
            return FinishExternalCnameAsync(reply, response, target, type, cancellationToken);
        }
        response.SetMessage(reply, DnsQueryStatus.Local);
        return default;
    }

    [System.Runtime.CompilerServices.AsyncMethodBuilder(typeof(System.Runtime.CompilerServices.PoolingAsyncValueTaskMethodBuilder))]
    private async ValueTask FinishExternalCnameAsync(DnsMessage reply, DnsScriptResponse response, DnsName target, DnsRecordType type, CancellationToken cancellationToken)
    {
        try
        {
            DnsMessage upstream = await Host.Client.QueryAsync(target, type, cancellationToken: cancellationToken);
            reply.Answers.AddRange(upstream.Answers);
            // Part of the answer comes from other servers, so it is not authoritative.
            reply.IsAuthoritative = false;
        }
        catch (DnsClientException)
        {
            reply.ResponseCode = DnsResponseCode.ServerFailure;
        }
        response.SetMessage(reply, DnsQueryStatus.Local);
    }
}
