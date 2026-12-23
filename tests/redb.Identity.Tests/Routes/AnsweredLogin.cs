using redb.Route.Abstractions;

namespace redb.Identity.Tests.Routes;

/// <summary>
/// The credential check of a test whose exchange already carries the login answer: it leaves the exchange as it is, so
/// <c>LoginFailureRecorderProcessor</c> reads the answer the test prepared.
/// </summary>
internal sealed class AnsweredLogin : IProcessor
{
    public static AnsweredLogin Instance { get; } = new();

    public Task Process(IExchange exchange, CancellationToken ct = default) => Task.CompletedTask;
}
