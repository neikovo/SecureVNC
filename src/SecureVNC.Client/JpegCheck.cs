namespace SecureVNC.Client;

/// <summary>
/// Looks at picture data from the remote computer before Windows does. Windows' decoder accepts many formats (TIFF, GIF,
/// EMF ...) whatever we call them; each is more code that a hostile computer could attack. Only baseline structure that
/// really is a JPEG of exactly the announced size gets through.
/// </summary>
internal static class JpegCheck
{
    public static bool IsJpegOfSize(ReadOnlySpan<byte> data, int width, int height)
    {
        if (data.Length < 4 || data[0] != 0xFF || data[1] != 0xD8) return false;
        int at = 2;
        while (at + 4 <= data.Length)
        {
            if (data[at] != 0xFF) return false;
            byte marker = data[at + 1];
            if (marker == 0xFF) { at++; continue; }   // padding
            int length = (data[at + 2] << 8) | data[at + 3];
            if (length < 2 || at + 2 + length > data.Length) return false;
            bool frameHeader = marker is >= 0xC0 and <= 0xCF and not (0xC4 or 0xC8 or 0xCC);
            if (frameHeader)
                return length >= 8 && ((data[at + 5] << 8) | data[at + 6]) == height && ((data[at + 7] << 8) | data[at + 8]) == width;
            if (marker is 0xDA or 0xD9) return false;   // picture data before any size
            at += 2 + length;
        }
        return false;
    }
}
