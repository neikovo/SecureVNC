namespace SecureVNC.Shared.Hosting;

/// <summary>
/// One writer at a time for a data file, across threads and processes (agent, Manager and Admin share users.json).
/// Uses a lock file inside the protected data folder: unlike a named Windows mutex, other users cannot take it first.
/// </summary>
public static class FileGate
{
    private static readonly object InProcess = new();
    private static readonly Dictionary<string, (FileStream Stream, int Depth)> Held = new(StringComparer.OrdinalIgnoreCase);

    public static IDisposable Enter(string file)
    {
        Monitor.Enter(InProcess);   // re-entrant: the same thread may nest
        try
        {
            var path = Path.GetFullPath(file) + ".lock";
            if (Held.TryGetValue(path, out var held))
            {
                Held[path] = (held.Stream, held.Depth + 1);
            }
            else
            {
                if (!Directory.Exists(Path.GetDirectoryName(path))) return new Release(null);   // nothing to protect yet
                Held[path] = (Open(path), 1);
            }
            return new Release(path);
        }
        catch
        {
            Monitor.Exit(InProcess);
            throw;
        }
    }

    private static FileStream Open(string path)
    {
        var until = DateTime.UtcNow.AddSeconds(10);
        while (true)
        {
            try
            {
                return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            }
            catch (Exception ex) when (ex is IOException && DateTime.UtcNow < until)
            {
                Thread.Sleep(10);
            }
        }
    }

    private sealed class Release(string? path) : IDisposable
    {
        private bool _done;

        public void Dispose()
        {
            if (_done) return;
            _done = true;
            if (path is not null)
            {
                var (stream, depth) = Held[path];
                if (depth > 1) Held[path] = (stream, depth - 1);
                else
                {
                    Held.Remove(path);
                    stream.Dispose();
                }
            }
            Monitor.Exit(InProcess);
        }
    }
}
