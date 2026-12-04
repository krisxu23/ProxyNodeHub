using System.Collections.Concurrent;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using ProxyNodeHub;
using ProxyNodeHub.Web;

namespace ProxyNodeHub.Discover;

/// <summary>
/// 无头发现入口：等价于 POST /api/explore 一路跑到完成，然后发布合并去重后的订阅。
///
/// 只读引用 core/ 与 web/，不改动其源码。core 的发现循环入口 DiscoveryWorker.DiscoverAsync
/// 是 internal（仅对 ProxyNodeHub.Tests 可见），因此这里用 core 的公开 API 复刻同一流程。
///
/// 路径约定（相对仓库根目录）：
///   state/    搜索历史、特征库、上一轮快照（StateStore + FeatureLibrary，两者构造函数都接受目录）
///   output/subscriptions.txt  合并去重后的订阅文本，一行一个节点
///
/// GitHub Token：读环境变量 PROXYNODEHUB_PAT。未设置则匿名运行——
/// 匿名搜索配额远低于带 Token（搜索接口 10 次/分钟且共享 IP 池），实际跑不完一轮完整发现，
/// 正式部署必须配置该变量。
/// </summary>
internal static class Program
{
    private static readonly object LogGate = new();
    private static readonly List<LogEntry> Entries = new();

    private static void Log(string message)
    {
        var entry = new LogEntry(DateTimeOffset.UtcNow, message);
        lock (LogGate) Entries.Add(entry);
        Console.WriteLine($"[{entry.At:yyyy-MM-dd HH:mm:ss}] {message}");
    }

    private static LogEntry[] SnapshotLogs()
    {
        lock (LogGate) return Entries.ToArray();
    }

    private static async Task<int> Main()
    {
        try
        {
            await RunAsync();
            return 0;
        }
        catch (Exception ex)
        {
            // 只打印异常本身；Token 从不进入日志或异常文本。
            Console.Error.WriteLine($"[失败] {ex.GetType().Name}: {ex.Message}");
            if (ex.StackTrace is not null) Console.Error.WriteLine(ex.StackTrace);
            return 1;
        }
    }

    private static async Task RunAsync()
    {
        var root = FindRepoRoot();
        var stateDir = Path.Combine(root, "state");
        var outputPath = Path.Combine(root, "output", "subscriptions.txt");
        Directory.CreateDirectory(stateDir);

        var token = Environment.GetEnvironmentVariable("PROXYNODEHUB_PAT");
        if (string.IsNullOrWhiteSpace(token))
        {
            // 匿名模式只够演示：搜索配额不足，跑完整轮发现大概率中途被限流。
            token = null;
            Log("未设置 PROXYNODEHUB_PAT，按匿名模式运行；匿名搜索配额不足以支撑一轮完整发现。");
        }
        else
        {
            Log("已读取 PROXYNODEHUB_PAT（值不打印）。");
        }

        var store = new StateStore(stateDir, new DiscoverySettings());
        var features = new FeatureLibrary(stateDir);
        var started = DateTimeOffset.UtcNow;
        var searched = new ConcurrentBag<string>();
        DiscoverySnapshot? snapshot = null;
        string? error = null;

        using var github = new GitHubService(token, restrictPublicSources: true);
        try
        {
            var settings = store.State.Settings;
            // 环境变量可覆盖每轮处理的仓库数与分析并发度。
            var repoCountRaw = Environment.GetEnvironmentVariable("PROXYNODEHUB_REPO_COUNT");
            if (int.TryParse(repoCountRaw, out var repoCountOverride) && repoCountOverride is >= 1 and <= 100)
            {
                settings = settings with { RepoCount = repoCountOverride };
                Log($"每轮仓库数覆盖为 {repoCountOverride}（环境变量 PROXYNODEHUB_REPO_COUNT）。");
            }
            var concRaw = Environment.GetEnvironmentVariable("PROXYNODEHUB_CONCURRENCY");
            if (int.TryParse(concRaw, out var concOverride) && concOverride is >= 1 and <= 10)
            {
                settings = settings with { AnalysisConcurrency = concOverride };
                Log($"分析并发度覆盖为 {concOverride}（环境变量 PROXYNODEHUB_CONCURRENCY）。");
            }
            await github.ConfigurePublicMirrorAsync(settings.DownloadMirror, CancellationToken.None);
            var exclusions = StateStore.ExplorationExclusions(store.State, started);

            // 与 Web 后台任务相同的 15 分钟预算，避免 CI 上无限挂起。
            using var budget = new CancellationTokenSource(TimeSpan.FromMinutes(15));
            snapshot = await DiscoverAsync(github, settings, features, exclusions, searched.Add, budget.Token);
            Log($"发现完成：{snapshot.Repositories.Length} 个仓库，{snapshot.Subscriptions.Length} 条有效订阅。");
            if (snapshot.FailedSearches + snapshot.FailedRepositories + snapshot.FailedDownloads > 0)
                Log($"部分来源失败：搜索 {snapshot.FailedSearches}，仓库 {snapshot.FailedRepositories}，下载 {snapshot.FailedDownloads}；发布本轮验证通过的结果。");
        }
        catch (OperationCanceledException)
        {
            error = "任务已取消或超过时限，保留上次结果。";
        }
        catch (Exception ex)
        {
            error = ex is InvalidDataException ? ex.Message : $"更新失败：{ex.GetType().Name}，保留上次结果。";
        }

        if (error is not null) Log(error);
        var finished = DateTimeOffset.UtcNow;
        store.FinishRun(snapshot,
            new RunHistory(started, finished, snapshot is not null, snapshot?.Subscriptions.Length ?? 0, error, SnapshotLogs()),
            searched.ToArray(), merge: true);
        if (snapshot is null) throw new InvalidOperationException(error ?? "本轮未产生有效快照。");

        var urls = store.State.Current?.Subscriptions ?? [];
        if (urls.Length == 0) throw new InvalidDataException("没有可发布的订阅。");

        using var exportBudget = new CancellationTokenSource(TimeSpan.FromMinutes(10));
        var merged = await MergeSubscriptionsAsync(github, urls, exportBudget.Token);
        Directory.CreateDirectory(Path.GetDirectoryName(outputPath)!);
        AtomicFile.Write(outputPath, merged);
        Log($"已发布 {outputPath}（{merged.Split('\n').Length - 1} 行节点）。");
    }

    /// <summary>
    /// 复刻 core/SubscriptionFinder + DiscoveryEngine 的一轮完整发现（等价 POST /api/explore）。
    /// </summary>
    private static async Task<DiscoverySnapshot> DiscoverAsync(GitHubService github, DiscoverySettings settings,
        FeatureLibrary features, HashSet<string> exclusions, Action<string> analyzed, CancellationToken ct)
    {
        var found = new Dictionary<string, GitHubRepo>(StringComparer.OrdinalIgnoreCase);
        var failedSearches = 0;
        var queries = DiscoveryEngine.ExtendedQueries(settings.InactiveDays);
        foreach (var query in queries)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                foreach (var repo in await github.SearchReposAsync(query, 30, ct, page: 1))
                    if (!repo.Fork && !GitHubAnalyzer.IsStale(repo) && !exclusions.Contains(repo.FullName))
                        found.TryAdd(repo.FullName, repo);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception ex) when (ex is HttpRequestException or JsonException or OperationCanceledException)
            {
                failedSearches++;
                Log($"搜索请求失败：{ex.GetType().Name}。");
            }
            // 搜索接口有独立的每分钟预算，即使带 Token 也要限速。
            await Task.Delay(TimeSpan.FromSeconds(1), ct);
        }
        // 若候选仍不足目标仓库数，补充第 2 页扩展覆盖面
        if (found.Count < settings.RepoCount)
        {
            foreach (var query in queries.Take(6))
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    foreach (var repo in await github.SearchReposAsync(query, 30, ct, page: 2))
                        if (!repo.Fork && !GitHubAnalyzer.IsStale(repo) && !exclusions.Contains(repo.FullName))
                            found.TryAdd(repo.FullName, repo);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                catch (Exception ex) when (ex is HttpRequestException or JsonException or OperationCanceledException) { }
                await Task.Delay(TimeSpan.FromSeconds(1), ct);
                if (found.Count >= settings.RepoCount) break;
            }
        }
        if (found.Count == 0)
            throw new InvalidDataException(exclusions.Count > 0
                ? "排除已分析或已收藏仓库后没有新来源；可重置搜索记忆或执行普通刷新。保留上次结果。"
                : "没有发现仓库，请检查网络或 GitHub API 限额；保留上次结果。");
        Log($"搜索命中 {found.Count} 个候选仓库。");

        var candidates = found.Values.Take(settings.RepoCount).Select(GitHubAnalyzer.ToRepoInfo).ToArray();
        var (repos, failed) = await AnalyzeAsync(github, candidates, settings, features, analyzed, ct);
        if (repos.Length == 0) throw new InvalidDataException("本轮没有验证通过的订阅，保留上次有效结果。");
        var urls = repos.SelectMany(r => r.Links).Select(l => l.Url).Distinct(StringComparer.Ordinal).ToArray();
        if (urls.Length == 0) throw new InvalidDataException("本轮没有验证通过的订阅，保留上次有效结果。");
        return new(DateTimeOffset.UtcNow, repos, urls, failedSearches, failed, github.FailedDownloads);
    }

    private static async Task<(RepoInfo[] Repositories, int Failed)> AnalyzeAsync(GitHubService github,
        RepoInfo[] candidates, DiscoverySettings settings, FeatureLibrary features, Action<string> analyzed,
        CancellationToken ct)
    {
        settings.Validate();
        using var limit = new SemaphoreSlim(settings.AnalysisConcurrency, settings.AnalysisConcurrency);
        var failed = 0;
        var completed = 0;
        var results = await Task.WhenAll(candidates.Select(async original =>
        {
            await limit.WaitAsync(ct);
            try
            {
                // 分析会就地修改模型：不能直接改已发布的快照/收藏实例。
                var repo = JsonSerializer.Deserialize<RepoInfo>(
                    JsonSerializer.Serialize(original, StateStore.JsonOptions), StateStore.JsonOptions)!;
                var outcome = await DiscoveryEngine.AnalyzeAsync(github, repo, ct, Log, features);
                if (!(outcome.CommitsSucceeded && outcome.SubscriptionsSucceeded)) Interlocked.Increment(ref failed);
                repo.Links = repo.Links
                    .Where(l => l.IsAnalyzed && l.IsValid && l.NodeCount > 0 && GitHubService.IsAllowedSubscription(l.Url))
                    .ToList();
                repo.TotalNodes = GitHubAnalyzer.BestNodeCount(repo);
                var done = Interlocked.Increment(ref completed);
                Log($"分析进度 {done}/{candidates.Length}");
                analyzed(repo.FullName);
                return repo.Links.Count > 0 ? repo : null;
            }
            finally { limit.Release(); }
        }));
        return (results.OfType<RepoInfo>().OrderByDescending(r => r.Score).ToArray(), failed);
    }

    private static readonly string[] TelegramChannels =
    {
        "v2rayng_org", "v2ray_free_conf", "PrivateVPNs", "FreeV2rays",
        "v2ray_configs_pool", "ConfigsHUB", "Hope_Net", "OutlineVpnOfficial",
        "meli_proxyy", "V2rayNGn", "forwardv2ray", "vpnfail_v2ray"
    };

    private static readonly Regex TgUriRegex = new(
        @"(?:vmess|vless|trojan|ss|ssr|hy2|hysteria2|hysteria|tuic|anytls)://[^\s""'<>\\`<]+",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    /// <summary>从公开 Telegram 频道网页版 (t.me/s/...) 抓取最新节点 URI</summary>
    private static async Task<List<string>> FetchTelegramChannelsAsync(CancellationToken ct)
    {
        var nodes = new ConcurrentBag<string>();
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
        http.DefaultRequestHeaders.Add("User-Agent", "Mozilla/5.0 (compatible; ProxyNodeHub/1.0)");
        using var limit = new SemaphoreSlim(6, 6);

        await Task.WhenAll(TelegramChannels.Select(async ch =>
        {
            await limit.WaitAsync(ct);
            try
            {
                var html = await http.GetStringAsync($"https://t.me/s/{ch}", ct);
                var decoded = WebUtility.HtmlDecode(html);
                foreach (Match m in TgUriRegex.Matches(decoded))
                {
                    var uri = m.Value.TrimEnd('.', ',', ';', '\'', '"', ')');
                    if (uri.Length > 12) nodes.Add(uri);
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch { }
            finally { limit.Release(); }
        }));

        var list = nodes.ToList();
        Log($"Telegram 公开频道补充抓取 {list.Count} 条原始节点。");
        return list;
    }

    /// <summary>
    /// 并发下载全部订阅 + 增量流式精确去重 (不再因总下载体积超过 16 MiB 而整轮失败)。
    /// 同时聚合 Telegram 公开频道抓取到的节点。
    /// </summary>
    private static async Task<string> MergeSubscriptionsAsync(GitHubService github, string[] urls, CancellationToken ct)
    {
        const int maxUniqueNodes = 150_000;
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var uniqueNodes = new List<string>();
        var gate = new object();
        var total = 0;
        var okCount = 0;
        var skipped = 0;

        void AddContent(string content)
        {
            var lines = NodeParser.SplitNodeLines(content);
            if (lines.Count == 0) return;
            lock (gate)
            {
                foreach (var line in lines)
                {
                    total++;
                    if (uniqueNodes.Count >= maxUniqueNodes) continue;
                    var key = NodeParser.GetDedupKey(line) ?? "h:" + line;
                    if (seen.Add(key)) uniqueNodes.Add(line);
                }
            }
        }

        using var limit = new SemaphoreSlim(10, 10);
        var tgTask = FetchTelegramChannelsAsync(ct);
        var dlTasks = urls.Select(async url =>
        {
            await limit.WaitAsync(ct);
            try
            {
                var content = await github.GetUrlAsync(url, ct)
                    ?? throw new HttpRequestException("Subscription download failed.");
                if (NodeParser.SplitNodeLines(content).Count == 0)
                    throw new InvalidDataException("不包含可解析节点。");
                AddContent(content);
                Interlocked.Increment(ref okCount);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception ex) when (ex is HttpRequestException or InvalidDataException)
            {
                Interlocked.Increment(ref skipped);
                Log($"跳过无法使用的订阅 {url}：{ex.Message}");
            }
            finally { limit.Release(); }
        });

        await Task.WhenAll(dlTasks);
        var tgNodes = await tgTask;
        if (tgNodes.Count > 0)
            AddContent(string.Join("\n", tgNodes));

        if (uniqueNodes.Count == 0)
            throw new InvalidDataException("所有订阅下载与频道抓取均未产出可用节点，未覆盖结果。");
        if (skipped > 0) Log($"共跳过 {skipped} 条失效订阅，成功处理 {okCount} 条订阅。");
        Log($"合并 {total} 条节点，精确去重后 {uniqueNodes.Count} 条。");
        return string.Join("\n", uniqueNodes) + "\n";
    }

    private static string FindRepoRoot()
    {
        var overrideRoot = Environment.GetEnvironmentVariable("PROXYNODEHUB_ROOT");
        if (!string.IsNullOrWhiteSpace(overrideRoot))
        {
            var full = Path.GetFullPath(overrideRoot);
            if (!File.Exists(Path.Combine(full, "ProxyNodeHub.slnx")))
                throw new DirectoryNotFoundException($"PROXYNODEHUB_ROOT={full} 下没有 ProxyNodeHub.slnx。");
            return full;
        }
        foreach (var start in new[] { Directory.GetCurrentDirectory(), AppContext.BaseDirectory })
        {
            var dir = new DirectoryInfo(Path.GetFullPath(start));
            while (dir is not null)
            {
                if (File.Exists(Path.Combine(dir.FullName, "ProxyNodeHub.slnx"))) return dir.FullName;
                dir = dir.Parent;
            }
        }
        throw new DirectoryNotFoundException("找不到仓库根目录（ProxyNodeHub.slnx）；请在仓库内运行或设置 PROXYNODEHUB_ROOT。");
    }
}
