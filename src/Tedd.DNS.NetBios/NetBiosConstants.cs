namespace Tedd.DNS.NetBios;

/// <summary>Protocol constants for NetBIOS Name Service (RFC 1001 / RFC 1002).</summary>
public static class NetBiosConstants
{
    /// <summary>Standard UDP port for NetBIOS Name Service (NBNS).</summary>
    public const int DefaultPort = 137;

    /// <summary>Fixed size of the NetBIOS Name Service message header in bytes.</summary>
    public const int HeaderSize = 12;

    /// <summary>Maximum length of the user-visible NetBIOS name portion (padded with spaces to 15 bytes).</summary>
    public const int MaxNameLength = 15;

    /// <summary>Length of a raw NetBIOS name including the 16th-byte suffix.</summary>
    public const int RawNameLength = 16;

    /// <summary>Length of a first-level encoded NetBIOS name (two ASCII letters 'A'..'P' per byte).</summary>
    public const int EncodedNameLength = 32;

    /// <summary>Maximum total wire length of a second-level encoded NetBIOS name including scope.</summary>
    public const int MaxWireNameLength = 255;

    /// <summary>RFC 1002 maximum UDP datagram size for standard NBNS packets.</summary>
    public const int MaxUdpPacketSize = 576;

    /// <summary>Default UDP receive buffer size (large enough for big NBSTAT responses).</summary>
    public const int DefaultBufferSize = 2048;

    /// <summary>Default TTL in seconds for registered NetBIOS names (approx. 3.5 days, 300,000 seconds).</summary>
    public const uint DefaultTtl = 300_000;
}

/// <summary>NetBIOS Name Service opcodes (4-bit field in header flags, RFC 1002 section 4.2.1.1).</summary>
public enum NetBiosOpcode : byte
{
    /// <summary>Name Query or Node Status Query.</summary>
    Query = 0,
    /// <summary>Name Registration Request or Response.</summary>
    Registration = 5,
    /// <summary>Name Release Request or Response.</summary>
    Release = 6,
    /// <summary>Wait For Acknowledgement (WACK) Response.</summary>
    Wack = 7,
    /// <summary>Name Refresh Request (RFC 1002).</summary>
    Refresh = 8,
    /// <summary>Alternate Name Refresh opcode used by some Microsoft implementations.</summary>
    RefreshAlt = 9,
    /// <summary>Multi-Homed Name Registration (Microsoft extension).</summary>
    MultiHomedRegistration = 15,
}

/// <summary>NetBIOS Name Service response codes (4-bit RCODE field in header flags).</summary>
public enum NetBiosResponseCode : byte
{
    /// <summary>No error.</summary>
    NoError = 0x0,
    /// <summary>Format error: request was invalidly formatted.</summary>
    FormatError = 0x1,
    /// <summary>Server failure: problem with NBNS, cannot process name.</summary>
    ServerFailure = 0x2,
    /// <summary>Name error: requested name does not exist.</summary>
    NameError = 0x3,
    /// <summary>Unsupported request error.</summary>
    UnsupportedRequest = 0x4,
    /// <summary>Refused error: for policy reasons server will not register this name from this host.</summary>
    Refused = 0x5,
    /// <summary>Active error: name is owned by another node.</summary>
    ActiveError = 0x6,
    /// <summary>Name in conflict error: a unique name is owned by more than one node.</summary>
    ConflictError = 0x7,
}

/// <summary>NetBIOS Name Service question and resource record types.</summary>
public enum NetBiosRecordType : ushort
{
    /// <summary>IPv4 address record (rarely used in NBNS).</summary>
    A = 0x0001,
    /// <summary>Name server record.</summary>
    NS = 0x0002,
    /// <summary>Null record.</summary>
    NULL = 0x000A,
    /// <summary>NetBIOS general Name Service resource record.</summary>
    NB = 0x0020,
    /// <summary>NetBIOS Node Status resource record.</summary>
    NBSTAT = 0x0021,
}

/// <summary>NetBIOS Name Service record class.</summary>
public enum NetBiosClass : ushort
{
    /// <summary>Internet class.</summary>
    IN = 0x0001,
}

/// <summary>Bit flags in the 16-bit NetBIOS Name Service header flags field.</summary>
[Flags]
public enum NetBiosHeaderFlags : ushort
{
    None = 0,
    /// <summary>Response flag (R): 0 = request, 1 = response.</summary>
    Response = 0x8000,
    /// <summary>Authoritative Answer (AA).</summary>
    AuthoritativeAnswer = 0x0400,
    /// <summary>Truncation (TC).</summary>
    Truncation = 0x0200,
    /// <summary>Recursion Desired (RD).</summary>
    RecursionDesired = 0x0100,
    /// <summary>Recursion Available (RA).</summary>
    RecursionAvailable = 0x0080,
    /// <summary>Broadcast (B): 1 = broadcast/multicast packet, 0 = unicast.</summary>
    Broadcast = 0x0010,
}

/// <summary>NetBIOS node type (2-bit ONT field in NB_FLAGS and NAME_FLAGS).</summary>
public enum NetBiosNodeType : byte
{
    /// <summary>Broadcast node (B-node).</summary>
    BNode = 0,
    /// <summary>Point-to-point / WINS node (P-node).</summary>
    PNode = 1,
    /// <summary>Mixed node (M-node: broadcast then WINS).</summary>
    MNode = 2,
    /// <summary>Hybrid node (H-node: WINS then broadcast).</summary>
    HNode = 3,
}

/// <summary>Bit flags in NB_FLAGS (address entries) and NAME_FLAGS (NBSTAT entries).</summary>
[Flags]
public enum NetBiosNameFlags : ushort
{
    None = 0,
    /// <summary>Group Name Flag (G): 0 = unique name, 1 = group name.</summary>
    Group = 0x8000,
    /// <summary>Owner Node Type (ONT) mask (bits 14..13).</summary>
    OwnerNodeTypeMask = 0x6000,
    /// <summary>Deregister Flag (DRG, NBSTAT only).</summary>
    Deregistering = 0x1000,
    /// <summary>Conflict Flag (CNF, NBSTAT only).</summary>
    Conflict = 0x0800,
    /// <summary>Active Name Flag (ACT, NBSTAT only).</summary>
    Active = 0x0400,
    /// <summary>Permanent Name Flag (PRM, NBSTAT only).</summary>
    Permanent = 0x0200,
}

/// <summary>Common 16th-byte NetBIOS name suffixes (resource types).</summary>
public static class NetBiosSuffix
{
    /// <summary>Workstation Service (unique) or Workgroup/Domain name (group).</summary>
    public const byte Workstation = 0x00;
    /// <summary>Messenger Service.</summary>
    public const byte Messenger = 0x03;
    /// <summary>RAS Server Service.</summary>
    public const byte RasServer = 0x06;
    /// <summary>Domain Master Browser.</summary>
    public const byte DomainMasterBrowser = 0x1B;
    /// <summary>Domain Controllers (group).</summary>
    public const byte DomainControllers = 0x1C;
    /// <summary>Master Browser.</summary>
    public const byte MasterBrowser = 0x1D;
    /// <summary>Browser Service Elections (group).</summary>
    public const byte BrowserElection = 0x1E;
    /// <summary>File Server Service (SMB / CIFS).</summary>
    public const byte FileServer = 0x20;
    /// <summary>RAS Client Service.</summary>
    public const byte RasClient = 0x21;
}
