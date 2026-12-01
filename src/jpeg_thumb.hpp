#pragma once

#include <cstdint>
#include <optional>
#include <vector>

// Chat-bubble thumbnail produced the way Android 8.0.80 recover does:
// BitmapUtil.E decodes the bytes, BitmapUtil.T(bitmap, 120, 120, false)
// sizes them, and BitmapUtil.B0 writes JPEG quality 90.
// A failed decode returns nullopt. Callers pass the backup thumbnail, or the
// mid or HD bytes when that thumbnail is absent.
struct ChatThumb {
  int width = 0;
  int height = 0;
  std::vector<std::uint8_t> jpeg;
};

std::optional<ChatThumb> chat_thumbnail(const std::uint8_t* data, std::size_t size);

// g61.k0.M1 only asks BitmapFactory whether the bytes have a size.
// turbojpeg reads a JPEG header, so a PNG or WEBP thumb is reported as absent.
bool jpeg_bounds_ok(const std::uint8_t* data, std::size_t size);
