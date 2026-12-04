using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using YamlDotNet.Core;
using YamlDotNet.RepresentationModel;

namespace ProxyNodeHub;

/// <summary>节点 URI 解析 / 计数 / 去重合并 (支持 URI / Base64 / Clash YAML / sing-box JSON)</summary>
public static class NodeParser
{
    private static readonly string[] Protocols =
    {
        "vmess://", "vless://", "trojan://", "ss://", "ssr://",
        "hy2://", "hysteria2://", "hysteria://", "tuic://", "anytls://"
    };

    private static readonly Regex InlineUriRegex = new(
        @"(?:vmess|vless|trojan|ss|ssr|hy2|hysteria2|hysteria|tuic|anytls)://[^\s""'<>\\`]+",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    /// <summary>统计内容中的节点数 (支持 URI / Base64 / Clash YAML / sing-box JSON)</summary>
    public static int CountNodes(string? content)
    {
        if (string.IsNullOrEmpty(content)) return 0;
        // Match YAML's printable-character boundary used by subs-check's Go parser.
        if (content.Any(c => char.IsControl(c) && c is not ('\t' or '\n' or '\r' or '\u0085'))) return 0;
        var lines = SplitNodeLines(content);
        if (lines.Count > 0) return lines.Count;
        try
        {
            var yaml = new YamlStream();
            yaml.Load(new System.IO.StringReader(content));
            if (yaml.Documents.Count != 1 || yaml.Documents[0].RootNode is not YamlMappingNode root ||
                !root.Children.TryGetValue(new YamlScalarNode("proxies"), out var value) || value is not YamlSequenceNode proxies)
                return 0;

            return proxies.Children.OfType<YamlMappingNode>().Count(proxy =>
                !string.IsNullOrWhiteSpace(YamlScalar(proxy, "name")) &&
                !string.IsNullOrWhiteSpace(YamlScalar(proxy, "type")) &&
                !string.IsNullOrWhiteSpace(YamlScalar(proxy, "server")) &&
                int.TryParse(YamlScalar(proxy, "port"), out var port) && port is >= 1 and <= 65535);
        }
        catch (YamlException) { return 0; }
    }

    private static string? YamlScalar(YamlMappingNode node, string key) =>
        node.Children.TryGetValue(new YamlScalarNode(key), out var value) && value is YamlScalarNode scalar ? scalar.Value : null;

    private static YamlMappingNode? YamlMap(YamlMappingNode node, string key) =>
        node.Children.TryGetValue(new YamlScalarNode(key), out var value) && value is YamlMappingNode map ? map : null;

    private static string? YamlSeqFirst(YamlMappingNode node, string key) =>
        node.Children.TryGetValue(new YamlScalarNode(key), out var value) && value is YamlSequenceNode seq
            ? seq.Children.OfType<YamlScalarNode>().FirstOrDefault()?.Value
            : null;

    /// <summary>把文本拆成节点 URI 行列表 (自动处理 Base64 / Clash YAML / sing-box JSON / 内嵌 URI)</summary>
    public static List<string> SplitNodeLines(string content)
    {
        var result = new List<string>();
        if (string.IsNullOrWhiteSpace(content)) return result;
        var text = content.Trim();

        // 1) 尝试解码整块 Base64
        if (!Protocols.Any(p => text.Contains(p, StringComparison.OrdinalIgnoreCase))
            && !text.Contains("proxies:", StringComparison.OrdinalIgnoreCase)
            && !text.Contains("\"outbounds\"", StringComparison.OrdinalIgnoreCase))
        {
            var decoded = TryDecodeBase64(text);
            if (decoded != null) text = decoded;
        }

        // 2) 逐行识别标准 URI (或从 Markdown/混杂文本提取内嵌 URI)
        foreach (var rawLine in text.Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.Length > 10 && Protocols.Any(p => line.StartsWith(p, StringComparison.OrdinalIgnoreCase)))
            {
                result.Add(line);
            }
            else if (line.Contains("://", StringComparison.Ordinal))
            {
                foreach (Match m in InlineUriRegex.Matches(line))
                {
                    var clean = m.Value.TrimEnd('.', ',', ';', '\'', '"', ')');
                    if (clean.Length > 12) result.Add(clean);
                }
            }
        }
        if (result.Count > 0) return result;

        // 3) 尝试 Clash YAML proxies -> URI
        var clashNodes = ExtractClashUris(text);
        if (clashNodes.Count > 0) return clashNodes;

        // 4) 尝试 sing-box JSON outbounds -> URI
        return ExtractSingboxUris(text);
    }

    private static string FormatHostPort(string server, int port) =>
        server.Contains(':') && !server.StartsWith('[') ? $"[{server}]:{port}" : $"{server}:{port}";

    private static string BuildQuery(Dictionary<string, string?> kv)
    {
        var pairs = kv
            .Where(x => !string.IsNullOrEmpty(x.Value))
            .Select(x => $"{Uri.EscapeDataString(x.Key)}={Uri.EscapeDataString(x.Value!)}");
        return string.Join("&", pairs);
    }

    private static List<string> ExtractClashUris(string content)
    {
        var list = new List<string>();
        if (!content.Contains("proxies", StringComparison.OrdinalIgnoreCase)) return list;
        try
        {
            var yaml = new YamlStream();
            yaml.Load(new System.IO.StringReader(content));
            if (yaml.Documents.Count != 1 || yaml.Documents[0].RootNode is not YamlMappingNode root ||
                !root.Children.TryGetValue(new YamlScalarNode("proxies"), out var value) || value is not YamlSequenceNode proxies)
                return list;

            foreach (var proxy in proxies.Children.OfType<YamlMappingNode>())
            {
                var type = (YamlScalar(proxy, "type") ?? "").Trim().ToLowerInvariant();
                var server = (YamlScalar(proxy, "server") ?? "").Trim();
                var name = (YamlScalar(proxy, "name") ?? "node").Trim();
                if (string.IsNullOrEmpty(type) || string.IsNullOrEmpty(server) ||
                    !int.TryParse(YamlScalar(proxy, "port"), out var port) || port is < 1 or > 65535)
                    continue;

                var hp = FormatHostPort(server, port);
                var frag = Uri.EscapeDataString(name);
                var net = (YamlScalar(proxy, "network") ?? "tcp").Trim().ToLowerInvariant();
                var tls = (YamlScalar(proxy, "tls") ?? "").Equals("true", StringComparison.OrdinalIgnoreCase);
                var sni = YamlScalar(proxy, "servername") ?? YamlScalar(proxy, "sni");
                var skipCert = (YamlScalar(proxy, "skip-cert-verify") ?? "").Equals("true", StringComparison.OrdinalIgnoreCase);
                var fp = YamlScalar(proxy, "client-fingerprint");
                var alpn = YamlSeqFirst(proxy, "alpn");

                string? path = null, host = null, svc = null;
                if (net == "ws" && YamlMap(proxy, "ws-opts") is { } wsOpts)
                {
                    path = YamlScalar(wsOpts, "path");
                    if (YamlMap(wsOpts, "headers") is { } hdrs) host = YamlScalar(hdrs, "Host") ?? YamlScalar(hdrs, "host");
                }
                else if (net == "grpc" && YamlMap(proxy, "grpc-opts") is { } grpcOpts)
                {
                    svc = YamlScalar(grpcOpts, "grpc-service-name");
                }
                else if (net == "h2" && YamlMap(proxy, "h2-opts") is { } h2Opts)
                {
                    path = YamlScalar(h2Opts, "path");
                    host = YamlSeqFirst(h2Opts, "host");
                }

                if (type == "ss")
                {
                    var cipher = YamlScalar(proxy, "cipher");
                    var pw = YamlScalar(proxy, "password");
                    if (string.IsNullOrEmpty(cipher) || string.IsNullOrEmpty(pw)) continue;
                    var userinfo = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{cipher}:{pw}"));
                    list.Add($"ss://{userinfo}@{hp}#{frag}");
                }
                else if (type == "trojan")
                {
                    var pw = YamlScalar(proxy, "password");
                    if (string.IsNullOrEmpty(pw)) continue;
                    var q = BuildQuery(new()
                    {
                        ["sni"] = sni,
                        ["type"] = net,
                        ["path"] = path,
                        ["host"] = host,
                        ["serviceName"] = svc,
                        ["allowInsecure"] = skipCert ? "1" : null,
                        ["fp"] = fp,
                        ["alpn"] = alpn
                    });
                    list.Add($"trojan://{Uri.EscapeDataString(pw)}@{hp}" + (q.Length > 0 ? $"?{q}" : "") + $"#{frag}");
                }
                else if (type == "vless")
                {
                    var uuid = YamlScalar(proxy, "uuid");
                    if (string.IsNullOrEmpty(uuid)) continue;
                    var reality = YamlMap(proxy, "reality-opts");
                    var pbk = reality != null ? YamlScalar(reality, "public-key") : null;
                    var sid = reality != null ? YamlScalar(reality, "short-id") : null;
                    var sec = !string.IsNullOrEmpty(pbk) ? "reality" : (tls ? "tls" : "none");
                    var q = BuildQuery(new()
                    {
                        ["encryption"] = "none",
                        ["security"] = sec,
                        ["type"] = net,
                        ["sni"] = sni,
                        ["flow"] = YamlScalar(proxy, "flow"),
                        ["pbk"] = pbk,
                        ["sid"] = sid,
                        ["fp"] = fp,
                        ["alpn"] = alpn,
                        ["path"] = path,
                        ["host"] = host,
                        ["serviceName"] = svc,
                        ["allowInsecure"] = skipCert ? "1" : null
                    });
                    list.Add($"vless://{Uri.EscapeDataString(uuid)}@{hp}?{q}#{frag}");
                }
                else if (type == "vmess")
                {
                    var uuid = YamlScalar(proxy, "uuid");
                    if (string.IsNullOrEmpty(uuid)) continue;
                    var aid = YamlScalar(proxy, "alterId") ?? "0";
                    var scy = YamlScalar(proxy, "cipher") ?? "auto";
                    var obj = new Dictionary<string, string>
                    {
                        ["v"] = "2",
                        ["ps"] = name,
                        ["add"] = server,
                        ["port"] = port.ToString(),
                        ["id"] = uuid,
                        ["aid"] = aid,
                        ["scy"] = scy,
                        ["net"] = net,
                        ["type"] = "none",
                        ["host"] = host ?? "",
                        ["path"] = svc ?? path ?? "",
                        ["tls"] = tls ? "tls" : "",
                        ["sni"] = sni ?? ""
                    };
                    var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(obj)));
                    list.Add($"vmess://{b64}");
                }
                else if (type is "hysteria2" or "hy2")
                {
                    var pw = YamlScalar(proxy, "password");
                    if (string.IsNullOrEmpty(pw)) continue;
                    var q = BuildQuery(new()
                    {
                        ["sni"] = sni,
                        ["insecure"] = skipCert ? "1" : null,
                        ["obfs"] = YamlScalar(proxy, "obfs"),
                        ["obfs-password"] = YamlScalar(proxy, "obfs-password"),
                        ["mport"] = YamlScalar(proxy, "ports"),
                        ["alpn"] = alpn
                    });
                    list.Add($"hy2://{Uri.EscapeDataString(pw)}@{hp}" + (q.Length > 0 ? $"?{q}" : "") + $"#{frag}");
                }
                else if (type == "tuic")
                {
                    var uuid = YamlScalar(proxy, "uuid");
                    var pw = YamlScalar(proxy, "password");
                    if (string.IsNullOrEmpty(uuid) || string.IsNullOrEmpty(pw)) continue;
                    var q = BuildQuery(new()
                    {
                        ["sni"] = sni,
                        ["congestion_control"] = YamlScalar(proxy, "congestion-controller"),
                        ["udp_relay_mode"] = YamlScalar(proxy, "udp-relay-mode"),
                        ["alpn"] = alpn,
                        ["allow_insecure"] = skipCert ? "1" : null
                    });
                    list.Add($"tuic://{Uri.EscapeDataString(uuid)}:{Uri.EscapeDataString(pw)}@{hp}" + (q.Length > 0 ? $"?{q}" : "") + $"#{frag}");
                }
                else if (type == "anytls")
                {
                    var pw = YamlScalar(proxy, "password");
                    if (string.IsNullOrEmpty(pw)) continue;
                    var q = BuildQuery(new()
                    {
                        ["sni"] = sni,
                        ["insecure"] = skipCert ? "1" : null,
                        ["alpn"] = alpn
                    });
                    list.Add($"anytls://{Uri.EscapeDataString(pw)}@{hp}" + (q.Length > 0 ? $"?{q}" : "") + $"#{frag}");
                }
            }
        }
        catch { }
        return list;
    }

    private static List<string> ExtractSingboxUris(string content)
    {
        var list = new List<string>();
        if (!content.Contains("\"outbounds\"", StringComparison.OrdinalIgnoreCase)) return list;
        try
        {
            using var doc = JsonDocument.Parse(content);
            if (!doc.RootElement.TryGetProperty("outbounds", out var outbounds) || outbounds.ValueKind != JsonValueKind.Array)
                return list;

            foreach (var ob in outbounds.EnumerateArray())
            {
                if (ob.ValueKind != JsonValueKind.Object) continue;
                var type = ob.TryGetProperty("type", out var tEl) ? tEl.GetString()?.ToLowerInvariant() : null;
                var server = ob.TryGetProperty("server", out var sEl) ? sEl.GetString() : null;
                var port = ob.TryGetProperty("server_port", out var pEl) && pEl.TryGetInt32(out var pv) ? pv : 0;
                var tag = ob.TryGetProperty("tag", out var tagEl) ? tagEl.GetString() ?? "node" : "node";
                if (string.IsNullOrEmpty(type) || string.IsNullOrEmpty(server) || port is < 1 or > 65535)
                    continue;

                var hp = FormatHostPort(server, port);
                var frag = Uri.EscapeDataString(tag);

                var hasTls = ob.TryGetProperty("tls", out var tlsEl) && tlsEl.ValueKind == JsonValueKind.Object &&
                             tlsEl.TryGetProperty("enabled", out var enEl) && enEl.ValueKind == JsonValueKind.True;
                var sni = hasTls && tlsEl.TryGetProperty("server_name", out var sniEl) ? sniEl.GetString() : null;
                var insecure = hasTls && tlsEl.TryGetProperty("insecure", out var insEl) && insEl.ValueKind == JsonValueKind.True;
                string? pbk = null, sid = null, fp = null;
                if (hasTls && tlsEl.TryGetProperty("reality", out var realEl) && realEl.ValueKind == JsonValueKind.Object &&
                    realEl.TryGetProperty("enabled", out var rEn) && rEn.ValueKind == JsonValueKind.True)
                {
                    pbk = realEl.TryGetProperty("public_key", out var pbkEl) ? pbkEl.GetString() : null;
                    sid = realEl.TryGetProperty("short_id", out var sidEl) ? sidEl.GetString() : null;
                }
                if (hasTls && tlsEl.TryGetProperty("utls", out var utlsEl) && utlsEl.ValueKind == JsonValueKind.Object)
                    fp = utlsEl.TryGetProperty("fingerprint", out var fpEl) ? fpEl.GetString() : null;

                var net = "tcp";
                string? path = null, host = null, svc = null;
                if (ob.TryGetProperty("transport", out var trEl) && trEl.ValueKind == JsonValueKind.Object)
                {
                    net = trEl.TryGetProperty("type", out var ttEl) ? ttEl.GetString() ?? "tcp" : "tcp";
                    path = trEl.TryGetProperty("path", out var paEl) ? paEl.GetString() : null;
                    svc = trEl.TryGetProperty("service_name", out var svEl) ? svEl.GetString() : null;
                    if (trEl.TryGetProperty("headers", out var hEl) && hEl.ValueKind == JsonValueKind.Object &&
                        hEl.TryGetProperty("Host", out var hhEl))
                        host = hhEl.GetString();
                }

                if (type == "shadowsocks")
                {
                    var method = ob.TryGetProperty("method", out var mEl) ? mEl.GetString() : null;
                    var pw = ob.TryGetProperty("password", out var pwEl) ? pwEl.GetString() : null;
                    if (string.IsNullOrEmpty(method) || string.IsNullOrEmpty(pw)) continue;
                    var userinfo = Convert.ToBase64String(Encoding.UTF8.GetBytes($"{method}:{pw}"));
                    list.Add($"ss://{userinfo}@{hp}#{frag}");
                }
                else if (type == "trojan")
                {
                    var pw = ob.TryGetProperty("password", out var pwEl) ? pwEl.GetString() : null;
                    if (string.IsNullOrEmpty(pw)) continue;
                    var q = BuildQuery(new()
                    {
                        ["sni"] = sni, ["type"] = net, ["path"] = path, ["host"] = host,
                        ["serviceName"] = svc, ["allowInsecure"] = insecure ? "1" : null, ["fp"] = fp
                    });
                    list.Add($"trojan://{Uri.EscapeDataString(pw)}@{hp}" + (q.Length > 0 ? $"?{q}" : "") + $"#{frag}");
                }
                else if (type == "vless")
                {
                    var uuid = ob.TryGetProperty("uuid", out var uEl) ? uEl.GetString() : null;
                    if (string.IsNullOrEmpty(uuid)) continue;
                    var flow = ob.TryGetProperty("flow", out var fEl) ? fEl.GetString() : null;
                    var sec = !string.IsNullOrEmpty(pbk) ? "reality" : (hasTls ? "tls" : "none");
                    var q = BuildQuery(new()
                    {
                        ["encryption"] = "none", ["security"] = sec, ["type"] = net, ["sni"] = sni,
                        ["flow"] = flow, ["pbk"] = pbk, ["sid"] = sid, ["fp"] = fp,
                        ["path"] = path, ["host"] = host, ["serviceName"] = svc,
                        ["allowInsecure"] = insecure ? "1" : null
                    });
                    list.Add($"vless://{Uri.EscapeDataString(uuid)}@{hp}?{q}#{frag}");
                }
                else if (type == "vmess")
                {
                    var uuid = ob.TryGetProperty("uuid", out var uEl) ? uEl.GetString() : null;
                    if (string.IsNullOrEmpty(uuid)) continue;
                    var aid = ob.TryGetProperty("alter_id", out var aEl) ? aEl.GetInt32().ToString() : "0";
                    var scy = ob.TryGetProperty("security", out var scEl) ? scEl.GetString() ?? "auto" : "auto";
                    var obj = new Dictionary<string, string>
                    {
                        ["v"] = "2", ["ps"] = tag, ["add"] = server, ["port"] = port.ToString(),
                        ["id"] = uuid, ["aid"] = aid, ["scy"] = scy, ["net"] = net, ["type"] = "none",
                        ["host"] = host ?? "", ["path"] = svc ?? path ?? "",
                        ["tls"] = hasTls ? "tls" : "", ["sni"] = sni ?? ""
                    };
                    var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(obj)));
                    list.Add($"vmess://{b64}");
                }
                else if (type == "hysteria2")
                {
                    var pw = ob.TryGetProperty("password", out var pwEl) ? pwEl.GetString() : null;
                    if (string.IsNullOrEmpty(pw)) continue;
                    var q = BuildQuery(new() { ["sni"] = sni, ["insecure"] = insecure ? "1" : null });
                    list.Add($"hy2://{Uri.EscapeDataString(pw)}@{hp}" + (q.Length > 0 ? $"?{q}" : "") + $"#{frag}");
                }
                else if (type == "tuic")
                {
                    var uuid = ob.TryGetProperty("uuid", out var uEl) ? uEl.GetString() : null;
                    var pw = ob.TryGetProperty("password", out var pwEl) ? pwEl.GetString() : null;
                    if (string.IsNullOrEmpty(uuid) || string.IsNullOrEmpty(pw)) continue;
                    var q = BuildQuery(new() { ["sni"] = sni, ["allow_insecure"] = insecure ? "1" : null });
                    list.Add($"tuic://{Uri.EscapeDataString(uuid)}:{Uri.EscapeDataString(pw)}@{hp}" + (q.Length > 0 ? $"?{q}" : "") + $"#{frag}");
                }
                else if (type == "anytls")
                {
                    var pw = ob.TryGetProperty("password", out var pwEl) ? pwEl.GetString() : null;
                    if (string.IsNullOrEmpty(pw)) continue;
                    var q = BuildQuery(new() { ["sni"] = sni, ["insecure"] = insecure ? "1" : null });
                    list.Add($"anytls://{Uri.EscapeDataString(pw)}@{hp}" + (q.Length > 0 ? $"?{q}" : "") + $"#{frag}");
                }
            }
        }
        catch { }
        return list;
    }

    private static string ShortHash(string s)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(s));
        return Convert.ToHexString(bytes)[..12];
    }

    /// <summary>提取精确去重键 (protocol|server:port|cred_hash)，避免同 CDN IP 不同凭据/路径节点被误删</summary>
    public static string? GetDedupKey(string uri)
    {
        try
        {
            uri = uri.Trim();
            var schemeIdx = uri.IndexOf("://", StringComparison.Ordinal);
            if (schemeIdx <= 0) return null;
            var proto = uri[..schemeIdx].ToLowerInvariant();
            if (proto == "hysteria2") proto = "hy2";

            if (proto == "vmess")
            {
                var json = TryDecodeBase64(uri[8..]);
                if (json == null) return null;
                using var doc = JsonDocument.Parse(json);
                var root = doc.RootElement;
                var add = root.TryGetProperty("add", out var a) ? a.GetString() : null;
                var port = root.TryGetProperty("port", out var p) ? p.ToString() : null;
                var id = root.TryGetProperty("id", out var idEl) ? idEl.GetString() : "";
                var path = root.TryGetProperty("path", out var paEl) ? paEl.GetString() : "";
                var host = root.TryGetProperty("host", out var hEl) ? hEl.GetString() : "";
                if (!string.IsNullOrEmpty(add) && !string.IsNullOrEmpty(port))
                    return $"{proto}|{add.ToLowerInvariant()}:{port}|{ShortHash($"{id}|{path}|{host}")}";
                return null;
            }

            if (proto is "vless" or "trojan" or "hy2" or "hysteria" or "tuic" or "anytls")
            {
                var withoutFrag = uri.Split('#', 2)[0];
                var rest = withoutFrag[(schemeIdx + 3)..];
                var atIdx = rest.LastIndexOf('@');
                var cred = atIdx >= 0 ? rest[..atIdx] : "";
                var hostAndQuery = atIdx >= 0 ? rest[(atIdx + 1)..] : rest;
                var qIdx = hostAndQuery.IndexOf('?');
                var hostPort = qIdx >= 0 ? hostAndQuery[..qIdx] : hostAndQuery;
                var query = qIdx >= 0 ? hostAndQuery[(qIdx + 1)..] : "";
                var slashIdx = hostPort.IndexOf('/');
                if (slashIdx >= 0) hostPort = hostPort[..slashIdx];
                if (!hostPort.Contains(':')) return null;
                return $"{proto}|{hostPort.ToLowerInvariant()}|{ShortHash($"{cred}|{query}")}";
            }

            if (proto == "ss")
            {
                var withoutFrag = uri.Split('#', 2)[0];
                var rest = withoutFrag[5..];
                if (rest.Contains('@'))
                {
                    var atIdx = rest.LastIndexOf('@');
                    var cred = rest[..atIdx];
                    var hostPort = rest[(atIdx + 1)..].Split('/', '?')[0];
                    if (hostPort.Contains(':'))
                        return $"{proto}|{hostPort.ToLowerInvariant()}|{ShortHash(cred)}";
                }
                else
                {
                    // Legacy ss://base64(method:password@host:port)
                    var decoded = TryDecodeBase64(rest.Split('/', '?')[0]);
                    if (decoded != null && decoded.Contains('@'))
                    {
                        var atIdx = decoded.LastIndexOf('@');
                        var cred = decoded[..atIdx];
                        var hostPort = decoded[(atIdx + 1)..];
                        if (hostPort.Contains(':'))
                            return $"{proto}|{hostPort.ToLowerInvariant()}|{ShortHash(cred)}";
                    }
                }
                return null;
            }

            if (proto == "ssr")
            {
                var decoded = TryDecodeBase64(uri[6..]);
                if (decoded != null)
                {
                    var parts = decoded.Split(':');
                    if (parts.Length > 5)
                        return $"{proto}|{parts[0].ToLowerInvariant()}:{parts[1]}|{ShortHash(string.Join(":", parts.Take(6)))}";
                }
            }
        }
        catch { }
        return null;
    }

    /// <summary>合并多个订阅内容: 解析 → 精确去重 → 输出</summary>
    public static (string plain, string base64, int total, int unique) MergeNodes(List<string> contents)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var nodes = new List<string>();
        int total = 0;

        foreach (var content in contents)
        {
            if (string.IsNullOrEmpty(content)) continue;
            foreach (var line in SplitNodeLines(content))
            {
                total++;
                var key = GetDedupKey(line) ?? "h:" + line;
                if (seen.Add(key))
                    nodes.Add(line);
            }
        }

        var plain = string.Join("\n", nodes);
        var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(plain));
        return (plain, b64, total, nodes.Count);
    }

    private static string? TryDecodeBase64(string s)
    {
        try
        {
            s = s.Trim().Replace("-", "+").Replace("_", "/");
            if (s.Length == 0) return null;
            switch (s.Length % 4)
            {
                case 2: s += "=="; break;
                case 3: s += "="; break;
                case 1: return null;
            }
            return Encoding.UTF8.GetString(Convert.FromBase64String(s));
        }
        catch { return null; }
    }
}
