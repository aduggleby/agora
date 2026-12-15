using Agora.Application.Utilities;

namespace Agora.Application.Tests;

/// <summary>
/// Covers the single serving policy for user-uploaded content: the extension decides the type,
/// only an allowlist is served inline, and everything else becomes an octet-stream attachment.
/// </summary>
public sealed class ContentTypePolicyTests
{
    [Theory]
    [InlineData("photo.png", "image/png")]
    [InlineData("PHOTO.PNG", "image/png")]
    [InlineData("scan.jpeg", "image/jpeg")]
    [InlineData("clip.mp4", "video/mp4")]
    [InlineData("song.mp3", "audio/mpeg")]
    [InlineData("report.pdf", "application/pdf")]
    [InlineData("notes.txt", "text/plain; charset=utf-8")]
    [InlineData("server.LOG", "text/plain; charset=utf-8")]
    [InlineData("report.md", "text/plain; charset=utf-8")]
    [InlineData("REPORT.MD", "text/plain; charset=utf-8")]
    [InlineData("data.csv", "text/plain; charset=utf-8")]
    [InlineData("data.json", "text/plain; charset=utf-8")]
    [InlineData("feed.xml", "text/plain; charset=utf-8")]
    [InlineData("app.js", "text/plain; charset=utf-8")]
    [InlineData("style.css", "text/plain; charset=utf-8")]
    [InlineData("setup.py", "text/plain; charset=utf-8")]
    public void Resolve_AllowlistedTypes_AreInlineWithTheirType(string fileName, string expectedType)
    {
        var plan = ContentTypePolicy.Resolve(fileName);

        Assert.Equal(expectedType, plan.ContentType);
        Assert.True(plan.Inline);
    }

    [Theory]
    [InlineData("text/plain", "text/plain; charset=utf-8")]
    [InlineData("text/csv", "text/csv; charset=utf-8")]
    [InlineData("application/json", "application/json; charset=utf-8")]
    [InlineData("application/xml", "application/xml; charset=utf-8")]
    [InlineData("image/svg+xml", "image/svg+xml; charset=utf-8")]
    [InlineData("application/ld+json", "application/ld+json; charset=utf-8")]
    [InlineData("text/plain; charset=iso-8859-1", "text/plain; charset=iso-8859-1")]
    [InlineData("text/plain;charset=UTF-8", "text/plain;charset=UTF-8")]
    [InlineData("image/png", "image/png")]
    [InlineData("application/pdf", "application/pdf")]
    [InlineData("application/octet-stream", "application/octet-stream")]
    [InlineData("application/zip", "application/zip")]
    public void WithUtf8Charset_AddsCharsetOnlyToTextWithoutOne(string contentType, string expected)
    {
        Assert.Equal(expected, ContentTypePolicy.WithUtf8Charset(contentType));
    }

    [Theory]
    [InlineData("page.html")]
    [InlineData("page.htm")]
    [InlineData("logo.svg")]
    [InlineData("doc.xhtml")]
    [InlineData("report.docx")]
    [InlineData("archive.zip")]
    [InlineData("unknown.xyz")]
    [InlineData("noextension")]
    [InlineData("")]
    [InlineData(null)]
    public void Resolve_EverythingElse_IsOctetStreamAttachment(string? fileName)
    {
        var plan = ContentTypePolicy.Resolve(fileName);

        Assert.Equal("application/octet-stream", plan.ContentType);
        Assert.False(plan.Inline);
    }

    [Theory]
    [InlineData("report.pdf", true)]
    [InlineData("photo.png", true)]
    [InlineData("page.html", true)]
    [InlineData("PAGE.HTM", true)]
    [InlineData("logo.svg", false)]
    [InlineData("doc.xhtml", false)]
    [InlineData("report.md", true)]
    [InlineData("data.csv", true)]
    [InlineData("report.docx", true)]
    [InlineData("sheet.XLSX", true)]
    [InlineData("data.zip", true)]
    [InlineData("backup.tar.gz", true)]
    [InlineData("unknown.xyz", false)]
    [InlineData("stream.ts", false)]
    [InlineData("noextension", false)]
    public void AllowsDirectLink_InlineTypesAndDownloadOnlyTypes(string fileName, bool expected)
    {
        Assert.Equal(expected, ContentTypePolicy.AllowsDirectLink(fileName));
    }

    [Theory]
    [InlineData("page.html")]
    [InlineData("report.docx")]
    [InlineData("data.zip")]
    public void DownloadOnlyDirectLinkTypes_AreNeverInline(string fileName)
    {
        Assert.True(ContentTypePolicy.AllowsDirectLink(fileName));
        Assert.False(ContentTypePolicy.Resolve(fileName).Inline);
        Assert.Equal("application/octet-stream", ContentTypePolicy.Resolve(fileName).ContentType);
    }

    [Theory]
    [InlineData("notes.txt", true)]
    [InlineData("script.py", true)]
    [InlineData("config.TOML", true)]
    [InlineData("report.pdf", false)]
    [InlineData("page.html", false)]
    [InlineData("logo.svg", false)]
    [InlineData("stream.ts", false)]
    public void IsPlainText_MatchesTheTextServingRule(string fileName, bool expected)
    {
        Assert.Equal(expected, ContentTypePolicy.IsPlainText(fileName));
    }

    [Fact]
    public void FromFileName_IgnoresAnyDeclaredType_ExtensionWins()
    {
        // A client declaring text/html for a .png upload is irrelevant: the policy only sees the name.
        Assert.Equal("image/png", ContentTypePolicy.FromFileName("invoice.png"));
        Assert.Equal("image/png", ContentTypePolicy.Resolve("invoice.png").ContentType);
        Assert.Equal("text/html", ContentTypePolicy.FromFileName("invoice.html"));
        Assert.Equal("application/octet-stream", ContentTypePolicy.FromFileName("invoice"));
    }

    [Theory]
    [InlineData("a.png", true)]
    [InlineData("a.JPG", true)]
    [InlineData("a.gif", true)]
    [InlineData("a.webp", true)]
    [InlineData("a.bmp", true)]
    [InlineData("a.avif", true)]
    [InlineData("a.svg", false)]
    [InlineData("a.pdf", false)]
    [InlineData("a.html", false)]
    public void IsRasterImage_ExcludesSvgAndNonImages(string fileName, bool expected)
    {
        Assert.Equal(expected, ContentTypePolicy.IsRasterImage(fileName));
    }

    [Theory]
    [InlineData("bg.jpg", true)]
    [InlineData("bg.jpeg", true)]
    [InlineData("bg.png", true)]
    [InlineData("bg.webp", true)]
    [InlineData("bg.svg", false)]
    [InlineData("bg.gif", false)]
    [InlineData("bg.html", false)]
    public void IsAllowedBackgroundImage_RejectsSvg(string fileName, bool expected)
    {
        Assert.Equal(expected, ContentTypePolicy.IsAllowedBackgroundImage(fileName));
    }
}
