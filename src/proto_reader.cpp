#include "proto_reader.hpp"

#include "common.hpp"

#include <stdexcept>

ProtoReader::ProtoReader(const std::uint8_t* data, std::size_t size) : cursor_(data), end_(data + size) {}

std::uint64_t ProtoReader::varint() {
  std::uint64_t value = 0;
  int shift = 0;
  while (cursor_ < end_ && shift <= 63) {
    const auto byte = *cursor_++;
    value |= static_cast<std::uint64_t>(byte & 0x7f) << shift;
    if ((byte & 0x80) == 0) return value;
    shift += 7;
  }
  throw std::runtime_error("protobuf varint truncated");
}

bool ProtoReader::next(ProtoField& field) {
  if (cursor_ >= end_) return false;
  const auto key = varint();
  field = ProtoField{};
  field.id = static_cast<int>(key >> 3);
  field.wire = static_cast<int>(key & 7);
  require(field.id > 0, "protobuf field id is 0");
  if (field.wire == 0) {
    field.varint = varint();
  } else if (field.wire == 1) {
    require(static_cast<std::size_t>(end_ - cursor_) >= 8, "protobuf fixed64 truncated");
    cursor_ += 8;
  } else if (field.wire == 2) {
    const auto length = varint();
    require(length <= static_cast<std::uint64_t>(end_ - cursor_), "protobuf length exceeds message");
    field.bytes.assign(cursor_, cursor_ + static_cast<std::size_t>(length));
    cursor_ += static_cast<std::size_t>(length);
  } else if (field.wire == 5) {
    require(static_cast<std::size_t>(end_ - cursor_) >= 4, "protobuf fixed32 truncated");
    cursor_ += 4;
  } else {
    throw std::runtime_error("unsupported protobuf wire type " + std::to_string(field.wire));
  }
  return true;
}

std::string proto_utf8(const std::vector<std::uint8_t>& bytes, const char* what) {
  std::string text(reinterpret_cast<const char*>(bytes.data()), bytes.size());
  require(text.find('\0') == std::string::npos, std::string(what) + " contains NUL byte");
  return text;
}

std::string utf8_field1(const std::vector<std::uint8_t>& message, const char* what) {
  ProtoReader reader(message.data(), message.size());
  ProtoField field;
  std::string text;
  bool found = false;
  while (reader.next(field)) {
    if (field.id == 1 && field.wire == 2) {
      text = proto_utf8(field.bytes, what);
      found = true;
    }
  }
  require(found, std::string(what) + " is missing string field 1");
  return text;
}

int as_int32(std::uint64_t value) {
  const auto bits = static_cast<std::uint32_t>(value);
  if (bits >= 0x80000000u) return static_cast<int>(static_cast<std::int64_t>(bits) - 0x100000000LL);
  return static_cast<int>(bits);
}

std::uint64_t varint_field1(const std::vector<std::uint8_t>& message, const char* what) {
  ProtoReader reader(message.data(), message.size());
  ProtoField field;
  bool found = false;
  std::uint64_t value = 0;
  while (reader.next(field)) {
    if (field.id == 1 && field.wire == 0) {
      value = field.varint;
      found = true;
    }
  }
  require(found, std::string(what) + " is missing field 1");
  return value;
}
