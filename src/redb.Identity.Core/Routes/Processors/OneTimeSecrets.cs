using System.Collections;
using System.Collections.Concurrent;
using System.Reflection;
using redb.Identity.Contracts.Common;

namespace redb.Identity.Core.Routes.Processors;

/// <summary>
/// Tells whether a result carries a one-time secret: a member marked <see cref="OneTimeSecretAttribute"/>
/// that is set, on the result itself or on a result type of redb.Identity.Contracts it holds, directly or in a
/// collection. The idempotency capture keeps such an answer out of its cache. The declaration is the marker on
/// the type; no route or operation is named here.
/// </summary>
internal static class OneTimeSecrets
{
    private const int MaxDepth = 8;

    private static readonly Assembly ContractsAssembly = typeof(OneTimeSecretAttribute).Assembly;
    private static readonly ConcurrentDictionary<Type, Member[]> Members = new();

    private readonly record struct Member(PropertyInfo Property, bool Secret);

    /// <summary><c>true</c> when <paramref name="result"/> holds a set member marked as a one-time secret.</summary>
    public static bool Carries(object? result) => CarriesAt(result, 0);

    private static bool CarriesAt(object? value, int depth)
    {
        if (value is null || depth > MaxDepth) return false;
        if (value is string) return false;

        if (value is IEnumerable items)
        {
            foreach (var item in items)
                if (CarriesAt(item, depth + 1)) return true;
            return false;
        }

        var type = value.GetType();
        if (type.Assembly != ContractsAssembly) return false;

        foreach (var member in Members.GetOrAdd(type, Describe))
        {
            var memberValue = member.Property.GetValue(value);
            if (member.Secret ? IsSet(memberValue) : CarriesAt(memberValue, depth + 1)) return true;
        }
        return false;
    }

    private static bool IsSet(object? value) => value switch
    {
        null => false,
        string s => s.Length > 0,
        IEnumerable items => items.GetEnumerator().MoveNext(),
        _ => true,
    };

    private static Member[] Describe(Type type) => type
        .GetProperties(BindingFlags.Public | BindingFlags.Instance)
        .Where(p => p.CanRead && p.GetIndexParameters().Length == 0)
        .Select(p => new Member(p, p.IsDefined(typeof(OneTimeSecretAttribute), inherit: true)))
        .Where(m => m.Secret || MayHoldResults(m.Property.PropertyType))
        .ToArray();

    // A member is looked into when its type is a Contracts type or a collection or an object that may hold one.
    private static bool MayHoldResults(Type type) =>
        type != typeof(string)
        && !type.IsPrimitive
        && !type.IsEnum
        && (type.Assembly == ContractsAssembly
            || type == typeof(object)
            || typeof(IEnumerable).IsAssignableFrom(type)
            || (type.IsGenericType && type.GetGenericArguments().Any(a => a.Assembly == ContractsAssembly)));
}
