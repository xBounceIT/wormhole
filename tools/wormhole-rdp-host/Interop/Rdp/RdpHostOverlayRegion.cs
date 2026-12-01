using System.Drawing;
using System.Drawing.Drawing2D;

namespace Wormhole.Interop.Rdp;

internal readonly record struct RdpHostOcclusion(int X, int Y, int Width, int Height, int Radius);

internal static class RdpHostOverlayRegion
{
    internal static RdpHostOcclusion[] ToWindowCoordinates(
        int x, int y, int width, int height, RdpHostOcclusion[]? occlusions)
    {
        if (occlusions is not { Length: > 0 and <= 8 }) return [];
        var result = new List<RdpHostOcclusion>(occlusions.Length);
        foreach (var overlay in occlusions)
        {
            if (overlay.Width is < 1 or > 32768 || overlay.Height is < 1 or > 32768) continue;
            // Keep the untrimmed rectangle so corners remain consistent across split windows.
            var left = (long)overlay.X - x;
            var top = (long)overlay.Y - y;
            if (left >= width || top >= height || left + overlay.Width <= 0 || top + overlay.Height <= 0)
                continue;
            result.Add(overlay with { X = (int)left, Y = (int)top });
        }
        return [.. result];
    }

    internal static Region? Create(int width, int height, RdpHostOcclusion[] occlusions)
    {
        if (occlusions.Length == 0) return null;
        var region = new Region(new Rectangle(0, 0, width, height));
        foreach (var overlay in occlusions)
        {
            var rectangle = new Rectangle(overlay.X, overlay.Y, overlay.Width, overlay.Height);
            var radius = Math.Clamp(overlay.Radius, 0, Math.Min(rectangle.Width, rectangle.Height) / 2);
            if (radius == 0)
            {
                region.Exclude(rectangle);
                continue;
            }
            using var path = new GraphicsPath();
            path.AddRoundedRectangle(rectangle, new Size(radius, radius));
            region.Exclude(path);
        }
        return region;
    }
}
