#pragma once

#include <cstdint>
#include <string>
#include <vector>

// Wire reader for the fields this project already proved. Unknown fields inside
// a known message are skipped so a later optional field does not break import.
struct ProtoField {
  int id = 0;
  int wire = 0;
  std::uint64_t varint = 0;
  std::vector<std::uint8_t> bytes;
};

class ProtoReader {
 public:
  ProtoReader(const std::uint8_t* data, std::size_t size);
  bool next(ProtoField& field);

 private:
  std::uint64_t varint();
  const std::uint8_t* cursor_;
  const std::uint8_t* end_;
};

std::string proto_utf8(const std::vector<std::uint8_t>& bytes, const char* what);
// UTF-8 text in field 1 of a length-delimited wrapper message.
std::string utf8_field1(const std::vector<std::uint8_t>& message, const char* what);
// Varint in field 1 of a length-delimited wrapper message.
std::uint64_t varint_field1(const std::vector<std::uint8_t>& message, const char* what);
// Low 32 bits of a protobuf int32. A negative value arrives as a 10-byte varint.
int as_int32(std::uint64_t value);
