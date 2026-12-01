#include "jpeg_thumb.hpp"

#include "common.hpp"

#include <turbojpeg.h>

#include <algorithm>
#include <cmath>
#include <cstring>
#include <stdexcept>
#include <vector>

namespace {

struct Rgba {
  int width = 0;
  int height = 0;
  std::vector<std::uint8_t> pixels;
};

// x.T compares height/width with integer division, then widens to float.
// A ratio of 2.5 therefore never takes the middle branch for whole pixels.
struct ThumbBox {
  int left = 0;
  int top = 0;
  int width = 0;
  int height = 0;
  int out_width = 0;
  int out_height = 0;
};

ThumbBox thumb_box(int width, int height) {
  ThumbBox box;
  box.width = width;
  box.height = height;
  if (height >= width) {
    const int quotient = height / width;
    if (quotient > 2) {
      box.height = static_cast<int>(static_cast<float>(width) * 2.5f);
      box.top = (height - box.height) / 2;
      box.out_width = 56;
      box.out_height = static_cast<int>(56 * 2.5f);
    } else {
      box.out_height = 120;
      box.out_width = static_cast<int>((static_cast<double>(120) * width) / static_cast<double>(height));
    }
  } else {
    const int quotient = width / height;
    if (quotient > 2) {
      box.width = static_cast<int>(static_cast<float>(height) * 2.5f);
      box.left = (width - box.width) / 2;
      box.out_height = 56;
      box.out_width = static_cast<int>(56 * 2.5f);
    } else {
      box.out_width = 120;
      box.out_height = static_cast<int>((static_cast<double>(120) * height) / static_cast<double>(width));
    }
  }
  return box;
}

std::uint8_t sample_channel(const Rgba& image, int x, int y, int channel) {
  x = std::clamp(x, 0, image.width - 1);
  y = std::clamp(y, 0, image.height - 1);
  return image.pixels[static_cast<std::size_t>((y * image.width + x) * 4 + channel)];
}

Rgba scale_bilinear(const Rgba& image, const ThumbBox& box) {
  Rgba cropped;
  cropped.width = box.width;
  cropped.height = box.height;
  cropped.pixels.resize(static_cast<std::size_t>(cropped.width) * cropped.height * 4);
  for (int y = 0; y < cropped.height; ++y) {
    const auto* row = image.pixels.data() + static_cast<std::size_t>((box.top + y) * image.width + box.left) * 4;
    std::memcpy(cropped.pixels.data() + static_cast<std::size_t>(y * cropped.width) * 4, row,
                static_cast<std::size_t>(cropped.width) * 4);
  }

  Rgba scaled;
  scaled.width = box.out_width;
  scaled.height = box.out_height;
  scaled.pixels.resize(static_cast<std::size_t>(scaled.width) * scaled.height * 4);
  for (int y = 0; y < scaled.height; ++y) {
    const double sy = (static_cast<double>(y) + 0.5) * cropped.height / scaled.height - 0.5;
    const int y0 = static_cast<int>(std::floor(sy));
    const double fy = sy - y0;
    for (int x = 0; x < scaled.width; ++x) {
      const double sx = (static_cast<double>(x) + 0.5) * cropped.width / scaled.width - 0.5;
      const int x0 = static_cast<int>(std::floor(sx));
      const double fx = sx - x0;
      auto* pixel = scaled.pixels.data() + static_cast<std::size_t>(y * scaled.width + x) * 4;
      for (int channel = 0; channel < 4; ++channel) {
        const double top = sample_channel(cropped, x0, y0, channel) * (1.0 - fx) +
                           sample_channel(cropped, x0 + 1, y0, channel) * fx;
        const double bottom = sample_channel(cropped, x0, y0 + 1, channel) * (1.0 - fx) +
                              sample_channel(cropped, x0 + 1, y0 + 1, channel) * fx;
        pixel[channel] = static_cast<std::uint8_t>(std::clamp(top * (1.0 - fy) + bottom * fy, 0.0, 255.0));
      }
    }
  }
  return scaled;
}

struct TjHandle {
  tjhandle raw = nullptr;
  explicit TjHandle(tjhandle value) : raw(value) {}
  ~TjHandle() {
    if (raw != nullptr) tjDestroy(raw);
  }
  TjHandle(const TjHandle&) = delete;
  TjHandle& operator=(const TjHandle&) = delete;
};

std::optional<Rgba> decode_rgba(const std::uint8_t* data, std::size_t size) {
  if (data == nullptr || size == 0 || size > static_cast<std::size_t>(0xffffffffu)) return std::nullopt;
  TjHandle jpeg(tjInitDecompress());
  if (jpeg.raw == nullptr) return std::nullopt;
  int width = 0;
  int height = 0;
  int subsamp = 0;
  int colorspace = 0;
  if (tjDecompressHeader3(jpeg.raw, data, static_cast<unsigned long>(size), &width, &height, &subsamp, &colorspace) != 0) {
    return std::nullopt;
  }
  if (width <= 0 || height <= 0 || width > 20000 || height > 20000) return std::nullopt;
  // A 20000px square would allocate about 1.6GB. Ordinary phone photos stay under 16 megapixels.
  if (static_cast<std::int64_t>(width) * static_cast<std::int64_t>(height) > 16LL * 1024 * 1024) return std::nullopt;
  Rgba image;
  image.width = width;
  image.height = height;
  image.pixels.resize(static_cast<std::size_t>(width) * static_cast<std::size_t>(height) * 4);
  if (tjDecompress2(jpeg.raw, data, static_cast<unsigned long>(size), image.pixels.data(), width, width * 4, height, TJPF_RGBA,
                    0) != 0) {
    return std::nullopt;
  }
  return image;
}

std::vector<std::uint8_t> encode_jpeg(const Rgba& image) {
  TjHandle jpeg(tjInitCompress());
  require(jpeg.raw != nullptr, "thumbnail encode failed");
  unsigned char* encoded = nullptr;
  unsigned long encoded_size = 0;
  const int rc = tjCompress2(jpeg.raw, image.pixels.data(), image.width, image.width * 4, image.height, TJPF_RGBA, &encoded,
                             &encoded_size, TJSAMP_420, 90, 0);
  if (rc != 0 || encoded == nullptr || encoded_size == 0) {
    if (encoded != nullptr) tjFree(encoded);
    throw std::runtime_error("thumbnail encode failed");
  }
  std::vector<std::uint8_t> bytes(encoded, encoded + encoded_size);
  tjFree(encoded);
  return bytes;
}

bool header_ok(const std::uint8_t* data, std::size_t size) {
  if (data == nullptr || size == 0 || size > static_cast<std::size_t>(0xffffffffu)) return false;
  TjHandle jpeg(tjInitDecompress());
  if (jpeg.raw == nullptr) return false;
  int width = 0;
  int height = 0;
  int subsamp = 0;
  int colorspace = 0;
  if (tjDecompressHeader3(jpeg.raw, data, static_cast<unsigned long>(size), &width, &height, &subsamp, &colorspace) != 0) {
    return false;
  }
  return width >= 0 && height >= 0;
}

}  // namespace

bool jpeg_bounds_ok(const std::uint8_t* data, std::size_t size) { return header_ok(data, size); }

std::optional<ChatThumb> chat_thumbnail(const std::uint8_t* data, std::size_t size) {
  const auto decoded = decode_rgba(data, size);
  if (!decoded) return std::nullopt;
  const auto box = thumb_box(decoded->width, decoded->height);
  if (box.left < 0 || box.top < 0 || box.width <= 0 || box.height <= 0 || box.out_width <= 0 || box.out_height <= 0 ||
      box.left + box.width > decoded->width || box.top + box.height > decoded->height) {
    return std::nullopt;
  }
  const auto scaled = scale_bilinear(*decoded, box);
  ChatThumb thumb;
  thumb.width = scaled.width;
  thumb.height = scaled.height;
  thumb.jpeg = encode_jpeg(scaled);
  return thumb;
}
