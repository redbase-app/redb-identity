using System.Net;
using System.Net.Sockets;

namespace redb.Identity.Core.Services;

/// <summary>
/// The primary handler of the HTTP clients that contact an address a client chose (its <c>jwks_uri</c>, a JAR
/// <c>request_uri</c>, its back-channel logout URI). <see cref="OutboundUrlGuard.ValidateAsync"/> checks the name
/// before a request as an early refusal; this handler makes the connection itself safe:
/// <list type="bullet">
///   <item>the host is resolved once, here, and the connection goes only to an address from that answer, so the name
///   cannot resolve to one address for the check and to another for the connection;</item>
///   <item>unless private targets are allowed, one non-public address in the answer refuses the name
///   (<see cref="OutboundUrlGuard.IsPublic"/>, IPv4-mapped forms included);</item>
///   <item>the approved addresses are tried in order until one connects, within the caller's cancellation and the
///   client's timeout;</item>
///   <item>redirects are not followed.</item>
/// </list>
/// TLS stays the handler's, validated against the request's host name. With a proxy configured the handler connects
/// to the proxy, not the target: the proxy endpoint is not checked by the address rule (a proxy usually sits on a
/// private address), the name pre-check is Identity's only check, and the proxy's policy decides where the request
/// ends.
/// </summary>
internal static class ClientChosenAddressHandler
{
    /// <summary>Resolves a host name to its addresses; replaceable in tests.</summary>
    internal delegate Task<IPAddress[]> Resolver(string host, CancellationToken ct);

    internal static SocketsHttpHandler Create(bool allowPrivateNetworkTargets, Resolver? resolve = null)
    {
        resolve ??= static (host, ct) => Dns.GetHostAddressesAsync(host, ct);
        var handler = new SocketsHttpHandler { AllowAutoRedirect = false };
        handler.ConnectCallback = (context, ct) => ConnectAsync(handler, context, allowPrivateNetworkTargets, resolve, ct);
        return handler;
    }

    private static async ValueTask<Stream> ConnectAsync(
        SocketsHttpHandler handler, SocketsHttpConnectionContext context, bool allowPrivate, Resolver resolve, CancellationToken ct)
    {
        var endpoint = context.DnsEndPoint;
        // Everything is the target and checked, except the one endpoint this handler's proxy configuration names for
        // this request: a wrong guess then refuses a connection, it never leaves one unchecked.
        var isTarget = !IsProxyEndpoint(handler, context.InitialRequestMessage.RequestUri, endpoint);

        var addresses = IPAddress.TryParse(Unbracket(endpoint.Host), out var literal)
            ? [literal]
            : await resolve(endpoint.Host, ct).ConfigureAwait(false);
        if (addresses.Length == 0)
            throw new HttpRequestException("The host does not resolve.");
        if (isTarget && !allowPrivate && addresses.Any(a => !OutboundUrlGuard.IsPublic(a)))
            throw new HttpRequestException("The host resolves to a non-public address.");

        Exception? last = null;
        foreach (var address in addresses)
        {
            var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(new IPEndPoint(address, endpoint.Port), ct).ConfigureAwait(false);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch (SocketException e)
            {
                socket.Dispose();
                last = e;
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }
        throw new HttpRequestException("No address of the host accepted the connection.", last);
    }

    /// <summary>
    /// True when <paramref name="endpoint"/> is the proxy the handler uses for <paramref name="requestUri"/>: the
    /// handler's <see cref="SocketsHttpHandler.Proxy"/>, or <see cref="HttpClient.DefaultProxy"/> when none is set,
    /// with the request not bypassed, compared by host and port. A proxy answer that names the request's own host is
    /// not a proxy.
    /// </summary>
    private static bool IsProxyEndpoint(SocketsHttpHandler handler, Uri? requestUri, DnsEndPoint endpoint)
    {
        if (requestUri is null || !handler.UseProxy) return false;
        var proxy = handler.Proxy ?? HttpClient.DefaultProxy;
        if (proxy is null || proxy.IsBypassed(requestUri)) return false;
        var proxyUri = proxy.GetProxy(requestUri);
        if (proxyUri is null) return false;
        if (SameEndpoint(proxyUri, requestUri.IdnHost, requestUri.Port)) return false;
        return SameEndpoint(proxyUri, endpoint.Host, endpoint.Port);
    }

    private static bool SameEndpoint(Uri uri, string host, int port) =>
        uri.Port == port && string.Equals(Unbracket(uri.IdnHost), Unbracket(host), StringComparison.OrdinalIgnoreCase);

    private static string Unbracket(string host) =>
        host.Length > 1 && host[0] == '[' && host[^1] == ']' ? host[1..^1] : host;
}
