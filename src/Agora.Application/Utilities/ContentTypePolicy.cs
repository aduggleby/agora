namespace Agora.Application.Utilities;

/// <summary>
/// Single source of truth for how user-uploaded content is typed and served.
/// The content type is derived from the file extension only; the type a client
/// declares in a multipart upload is never trusted. Only a short allowlist of
/// types may be served inline; everything else is served as
/// <c>application/octet-stream</c> with <c>Content-Disposition: attachment</c>.
/// </summary>
public static class ContentTypePolicy
{
    public const string OctetStream = "application/octet-stream";

    /// <summary>How a stored file must be sent back to a browser. Inline text types carry <c>charset=utf-8</c>.</summary>
    public sealed record ServePlan(string ContentType, bool Inline);

    private static readonly Dictionary<string, string> ExtensionMap = new(StringComparer.Ordinal)
    {
        // raster images (inline)
        [".png"] = "image/png",
        [".jpg"] = "image/jpeg",
        [".jpeg"] = "image/jpeg",
        [".gif"] = "image/gif",
        [".webp"] = "image/webp",
        [".avif"] = "image/avif",
        [".bmp"] = "image/bmp",
        // video (inline)
        [".mp4"] = "video/mp4",
        [".m4v"] = "video/mp4",
        [".webm"] = "video/webm",
        [".mov"] = "video/quicktime",
        [".ogv"] = "video/ogg",
        // audio (inline)
        [".mp3"] = "audio/mpeg",
        [".wav"] = "audio/wav",
        [".ogg"] = "audio/ogg",
        [".oga"] = "audio/ogg",
        [".m4a"] = "audio/mp4",
        [".aac"] = "audio/aac",
        [".flac"] = "audio/flac",
        [".weba"] = "audio/webm",
        // documents
        [".pdf"] = "application/pdf",
        [".txt"] = "text/plain",
        [".log"] = "text/plain",
        // known but never inline
        [".svg"] = "image/svg+xml",
        [".svgz"] = "image/svg+xml",
        [".html"] = "text/html",
        [".htm"] = "text/html",
        [".xhtml"] = "application/xhtml+xml",
        [".xml"] = "text/xml",
        [".js"] = "text/javascript",
        [".mjs"] = "text/javascript",
        [".css"] = "text/css",
        [".json"] = "application/json",
        [".md"] = "text/markdown",
        [".csv"] = "text/csv",
        [".zip"] = "application/zip"
    };

    private static readonly HashSet<string> InlineSafeTypes = new(StringComparer.Ordinal)
    {
        "image/png",
        "image/jpeg",
        "image/gif",
        "image/webp",
        "image/avif",
        "image/bmp",
        "video/mp4",
        "video/webm",
        "video/quicktime",
        "video/ogg",
        "audio/mpeg",
        "audio/wav",
        "audio/ogg",
        "audio/mp4",
        "audio/aac",
        "audio/flac",
        "audio/webm",
        "application/pdf",
        "text/plain"
    };

    /// <summary>
    /// Text formats opened in the browser as <c>text/plain; charset=utf-8</c> instead of their own type, so they are
    /// readable (also by AI assistants fetching a direct link) but never rendered or run: with <c>nosniff</c> and the
    /// sandbox CSP a browser only shows the characters. SVG, XHTML and HTML are deliberately absent, and so is
    /// <c>.ts</c>, which is also MPEG transport-stream video.
    /// </summary>
    private static readonly HashSet<string> PlainTextExtensions = new(StringComparer.Ordinal)
    {
        // text data
        ".md", ".markdown", ".csv", ".tsv", ".json", ".jsonl", ".yaml", ".yml", ".toml", ".xml", ".ics", ".vcf",
        // code and configuration
        ".js", ".mjs", ".cjs", ".tsx", ".jsx", ".css", ".scss", ".py", ".cs", ".csproj", ".java", ".kt", ".go",
        ".rs", ".rb", ".php", ".swift", ".c", ".h", ".cpp", ".hpp", ".sh", ".bash", ".ps1", ".sql", ".diff", ".patch",
        ".ini", ".conf", ".cfg", ".env", ".properties", ".gradle", ".tf", ".graphql", ".proto"
    };

    /// <summary>
    /// Types a direct link may hold although they are never served inline: the link downloads the file as an
    /// <c>application/octet-stream</c> attachment (HTML, office documents, archives).
    /// </summary>
    private static readonly HashSet<string> DownloadOnlyDirectLinkExtensions = new(StringComparer.Ordinal)
    {
        ".html", ".htm",
        ".docx", ".xlsx", ".pptx", ".doc", ".xls", ".ppt", ".odt", ".ods", ".odp", ".rtf", ".epub",
        ".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".bz2", ".xz"
    };

    /// <summary>Content type derived from the extension of <paramref name="fileName"/>; unknown extensions map to <see cref="OctetStream"/>.</summary>
    public static string FromFileName(string? fileName)
    {
        var extension = NormalizeExtension(fileName);
        return extension.Length > 0 && ExtensionMap.TryGetValue(extension, out var contentType)
            ? contentType
            : OctetStream;
    }

    /// <summary>
    /// Decides the response content type and disposition for a stored file. Any stored or
    /// client-declared type is ignored on purpose; only the extension counts.
    /// </summary>
    public static ServePlan Resolve(string? fileName)
    {
        if (PlainTextExtensions.Contains(NormalizeExtension(fileName)))
        {
            return new ServePlan("text/plain; charset=utf-8", Inline: true);
        }

        var contentType = FromFileName(fileName);
        return InlineSafeTypes.Contains(contentType)
            ? new ServePlan(WithUtf8Charset(contentType), Inline: true)
            : new ServePlan(OctetStream, Inline: false);
    }

    /// <summary>
    /// Appends <c>; charset=utf-8</c> to textual types (<c>text/*</c>, JSON, XML, SVG) that carry no charset.
    /// Responses are sent with <c>nosniff</c>, so without an explicit charset browsers decode UTF-8 text as
    /// windows-1252 and garble umlauts and typographic quotes. Binary types and an existing charset are left alone.
    /// </summary>
    public static string WithUtf8Charset(string contentType)
    {
        if (contentType.Contains("charset=", StringComparison.OrdinalIgnoreCase))
        {
            return contentType;
        }

        var mediaType = contentType.Split(';', 2)[0].Trim().ToLowerInvariant();
        var textual = mediaType.StartsWith("text/", StringComparison.Ordinal)
            || mediaType is "application/json" or "application/xml" or "image/svg+xml"
            || mediaType.EndsWith("+json", StringComparison.Ordinal)
            || mediaType.EndsWith("+xml", StringComparison.Ordinal);
        return textual ? contentType.TrimEnd().TrimEnd(';') + "; charset=utf-8" : contentType;
    }

    /// <summary>
    /// True when the file may be a temporary direct link: every type served inline (opened in the browser, text as
    /// plain text) plus the download-only types (HTML, office documents, archives), which <see cref="Resolve"/> still
    /// serves as an <c>application/octet-stream</c> attachment, so the link downloads them and never renders them.
    /// </summary>
    public static bool AllowsDirectLink(string? fileName) =>
        Resolve(fileName).Inline || DownloadOnlyDirectLinkExtensions.Contains(NormalizeExtension(fileName));

    /// <summary>True when the file is opened as plain text (<c>.txt</c>, <c>.log</c> and the plain-text formats); previews render it as text.</summary>
    public static bool IsPlainText(string? fileName) =>
        Resolve(fileName).ContentType.StartsWith("text/plain", StringComparison.Ordinal);

    /// <summary>True when the extension denotes a raster image that may be rendered inline (SVG excluded).</summary>
    public static bool IsRasterImage(string? fileName)
    {
        var contentType = FromFileName(fileName);
        return contentType.StartsWith("image/", StringComparison.Ordinal) && InlineSafeTypes.Contains(contentType);
    }

    /// <summary>Extensions accepted for download-page background images.</summary>
    public static bool IsAllowedBackgroundImage(string? fileName)
    {
        return NormalizeExtension(fileName) is ".jpg" or ".jpeg" or ".png" or ".webp";
    }

    private static string NormalizeExtension(string? fileName)
    {
        return (Path.GetExtension(fileName ?? string.Empty) ?? string.Empty).Trim().ToLowerInvariant();
    }
}
