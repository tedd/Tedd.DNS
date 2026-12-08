using System.Collections.Frozen;

namespace Tedd.DNS.Web.Components.Shared;

/// <summary>The line icons of the web interface: SVG content for a 24 x 24 view box, drawn with the current text color.</summary>
public static class Icons
{
    private static readonly FrozenDictionary<string, string> Paths = new Dictionary<string, string>
    {
        ["dashboard"] = """<rect x="3" y="3" width="8" height="9" rx="1.5"/><rect x="13" y="3" width="8" height="5" rx="1.5"/><rect x="13" y="10" width="8" height="11" rx="1.5"/><rect x="3" y="14" width="8" height="7" rx="1.5"/>""",
        ["list"] = """<path d="M8 6h12M8 12h12M8 18h12"/><path d="M4 6h.01M4 12h.01M4 18h.01"/>""",
        ["groups"] = """<circle cx="9" cy="8" r="3.2"/><path d="M3 20c0-3.3 2.7-6 6-6s6 2.7 6 6"/><circle cx="17.5" cy="9" r="2.4"/><path d="M16.5 14.2c2.6.3 4.5 2.4 4.5 5.3"/>""",
        ["clients"] = """<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/>""",
        ["globe"] = """<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3.2 3 14.8 0 18M12 3c-3 3.2-3 14.8 0 18"/>""",
        ["file"] = """<path d="M6 3h9l4 4v14H6z"/><path d="M15 3v4h4M9 12h7M9 16h7"/>""",
        ["shield"] = """<path d="M12 3l8 3v6c0 4.6-3.2 8-8 9-4.8-1-8-4.4-8-9V6z"/>""",
        ["shield-check"] = """<path d="M12 3l8 3v6c0 4.6-3.2 8-8 9-4.8-1-8-4.4-8-9V6z"/><path d="M8.5 12l2.5 2.5 4.5-5"/>""",
        ["shield-off"] = """<path d="M12 3l8 3v6c0 4.6-3.2 8-8 9-4.8-1-8-4.4-8-9V6z"/><path d="M4 3l16 18"/>""",
        ["code"] = """<path d="M8 7l-5 5 5 5M16 7l5 5-5 5M13.5 4l-3 16"/>""",
        ["settings"] = """<path d="M4 6h8M16 6h4M4 12h2M10 12h10M4 18h10M18 18h2"/><circle cx="14" cy="6" r="2"/><circle cx="8" cy="12" r="2"/><circle cx="16" cy="18" r="2"/>""",
        ["tools"] = """<circle cx="7" cy="17" r="3"/><path d="M9.2 14.8L18 6M15 5l4 4M12.5 8.5l3 3"/>""",
        ["server"] = """<rect x="3" y="4" width="18" height="6" rx="1.5"/><rect x="3" y="14" width="18" height="6" rx="1.5"/><path d="M7 7h.01M7 17h.01M11 7h6M11 17h6"/>""",
        ["user"] = """<circle cx="12" cy="8" r="3.5"/><path d="M5 20c0-3.9 3.1-7 7-7s7 3.1 7 7"/>""",
        ["key"] = """<circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M16 7l3 3"/>""",
        ["lock"] = """<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>""",
        ["search"] = """<circle cx="11" cy="11" r="6.5"/><path d="M16 16l5 5"/>""",
        ["plus"] = """<path d="M12 5v14M5 12h14"/>""",
        ["x"] = """<path d="M6 6l12 12M18 6L6 18"/>""",
        ["check"] = """<path d="M5 12.5l4.5 4.5L19 7.5"/>""",
        ["trash"] = """<path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 11v6M14 11v6"/>""",
        ["edit"] = """<path d="M4 20h4L19 9l-4-4L4 16z"/><path d="M13.5 6.5l4 4"/>""",
        ["copy"] = """<rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2"/>""",
        ["refresh"] = """<path d="M20 12a8 8 0 0 1-14.3 4.9M4 12a8 8 0 0 1 14.3-4.9"/><path d="M19 3v4.5h-4.5M5 21v-4.5h4.5"/>""",
        ["download"] = """<path d="M12 4v11M7 11l5 5 5-5M5 20h14"/>""",
        ["upload"] = """<path d="M12 16V5M7 9l5-5 5 5M5 20h14"/>""",
        ["play"] = """<path d="M7 5l12 7-12 7z"/>""",
        ["pause"] = """<path d="M8 5v14M16 5v14"/>""",
        ["clock"] = """<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.5 2"/>""",
        ["alert"] = """<path d="M12 4l9 16H3z"/><path d="M12 10v4M12 17h.01"/>""",
        ["info"] = """<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>""",
        ["chevron-down"] = """<path d="M6 9l6 6 6-6"/>""",
        ["chevron-right"] = """<path d="M9 6l6 6-6 6"/>""",
        ["chevron-left"] = """<path d="M15 6l-6 6 6 6"/>""",
        ["menu"] = """<path d="M4 7h16M4 12h16M4 17h16"/>""",
        ["sun"] = """<circle cx="12" cy="12" r="4"/><path d="M12 2v2.5M12 19.5V22M2 12h2.5M19.5 12H22M4.9 4.9l1.8 1.8M17.3 17.3l1.8 1.8M4.9 19.1l1.8-1.8M17.3 6.7l1.8-1.8"/>""",
        ["moon"] = """<path d="M20 14.5A8.5 8.5 0 0 1 9.5 4a8.5 8.5 0 1 0 10.5 10.5z"/>""",
        ["logout"] = """<path d="M14 4h4a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-4M10 8l-4 4 4 4M6 12h10"/>""",
        ["activity"] = """<path d="M3 12h4l3-8 4 16 3-8h4"/>""",
        ["database"] = """<ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v6c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6"/>""",
        ["network"] = """<rect x="9" y="3" width="6" height="5" rx="1"/><rect x="3" y="16" width="6" height="5" rx="1"/><rect x="15" y="16" width="6" height="5" rx="1"/><path d="M12 8v4M6 16v-4h12v4"/>""",
        ["ban"] = """<circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/>""",
        ["zap"] = """<path d="M13 3L5 13h6l-1 8 8-10h-6z"/>""",
        ["home"] = """<path d="M4 11l8-7 8 7v9H4z"/><path d="M10 20v-6h4v6"/>""",
        ["external"] = """<path d="M14 5h5v5M19 5l-8 8M17 14v5H5V7h5"/>""",
        ["filter"] = """<path d="M4 5h16l-6 7v6l-4 2v-8z"/>""",
        ["terminal"] = """<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 9l3 3-3 3M13 15h4"/>""",
        ["certificate"] = """<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M7 8h7M7 12h4"/><circle cx="17" cy="16" r="2.5"/><path d="M15.8 18.2L15 22l2-1 2 1-.8-3.8"/>""",
        ["archive"] = """<rect x="3" y="4" width="18" height="5" rx="1"/><path d="M5 9v11h14V9M10 13h4"/>""",
        ["percent"] = """<path d="M19 5L5 19"/><circle cx="7" cy="7" r="2.5"/><circle cx="17" cy="17" r="2.5"/>""",
        ["eye"] = """<path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>""",
        ["more"] = """<path d="M5 12h.01M12 12h.01M19 12h.01"/>"""
    }.ToFrozenDictionary();

    /// <summary>The names of all icons.</summary>
    public static IEnumerable<string> Names => Paths.Keys;

    /// <summary>The SVG content of an icon. An unknown name gives a plain circle, so that a typing error is visible.</summary>
    public static string Get(string name) => Paths.TryGetValue(name, out string? path) ? path : """<circle cx="12" cy="12" r="8"/>""";
}
