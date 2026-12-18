namespace Tedd.DNS.Web.Components.Shared;

/// <summary>One line of a <see cref="LineChart"/>: a name, a CSS color, and a value (or null for a gap) for each time.</summary>
public sealed record LineSeries(string Name, string Color, IReadOnlyList<double?> Values);
