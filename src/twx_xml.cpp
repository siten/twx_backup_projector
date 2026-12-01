#include "twx_xml.hpp"

#include "common.hpp"

#include <boost/algorithm/string.hpp>

#include <cstring>
#include <limits>
#include <sstream>
#include <stdexcept>

namespace {

constexpr unsigned kXmlSave = pugi::format_raw | pugi::format_no_declaration;
constexpr unsigned kNoticeFlags = pugi::parse_default | pugi::parse_ws_pcdata | pugi::parse_comments;

bool kotlin_space(char32_t code) {
  if (code > 0xFFFF) return false;
  const auto unit = static_cast<unsigned>(code);
  if (unit >= 0x0009 && unit <= 0x000D) return true;
  if (unit >= 0x001C && unit <= 0x0020) return true;
  if (unit == 0x00A0 || unit == 0x1680 || unit == 0x202F || unit == 0x205F || unit == 0x3000) return true;
  if (unit >= 0x2000 && unit <= 0x200A) return true;
  return unit == 0x2028 || unit == 0x2029;
}

template <typename Visit>
void each_utf16(std::string_view text, Visit&& visit) {
  const auto* cursor = reinterpret_cast<const unsigned char*>(text.data());
  const auto* end = cursor + text.size();
  while (cursor < end) {
    const unsigned char lead = *cursor++;
    int need = 0;
    char32_t code = lead;
    if (lead < 0x80) {
      visit(code);
      continue;
    }
    if ((lead & 0xE0) == 0xC0) {
      need = 1;
      code = lead & 0x1F;
    } else if ((lead & 0xF0) == 0xE0) {
      need = 2;
      code = lead & 0x0F;
    } else if ((lead & 0xF8) == 0xF0) {
      need = 3;
      code = lead & 0x07;
    } else {
      visit(lead);
      continue;
    }
    const auto* mark = cursor;
    bool ok = true;
    for (int extra = 0; extra < need; ++extra) {
      if (cursor >= end || (*cursor & 0xC0) != 0x80) {
        ok = false;
        break;
      }
      code = (code << 6) | (*cursor++ & 0x3F);
    }
    if (!ok || code > 0x10FFFF || (code >= 0xD800 && code <= 0xDFFF)) {
      cursor = mark;
      visit(lead);
      continue;
    }
    if (code <= 0xFFFF) {
      visit(code);
    } else {
      code -= 0x10000;
      visit(0xD800u + (code >> 10));
      visit(0xDC00u + (code & 0x3FF));
    }
  }
}

void append_unit(std::string& out, char32_t unit) {
  if (unit < 0x80) {
    out.push_back(static_cast<char>(unit));
  } else if (unit < 0x800) {
    out.push_back(static_cast<char>(0xC0 | (unit >> 6)));
    out.push_back(static_cast<char>(0x80 | (unit & 0x3F)));
  } else {
    out.push_back(static_cast<char>(0xE0 | (unit >> 12)));
    out.push_back(static_cast<char>(0x80 | ((unit >> 6) & 0x3F)));
    out.push_back(static_cast<char>(0x80 | (unit & 0x3F)));
  }
}

int child_int(const pugi::xml_node& node, const char* name) {
  return node.child(name).text().as_int(0);
}

int storage_family(int type) {
  switch (type) {
    case -2130706383:
    case -2113929167:
    case -2097151951:
    case -1879048191:
    case -1879048190:
    case -1879048189:
    case -1879048186:
    case -1879048185:
    case -1879048183:
    case -1879048176:
    case 74:
    case 83:
    case 84:
    case 87:
    case 95:
    case 102:
    case 103:
    case 131:
    case 132:
    case 1048625:
    case 16777265:
    case 268435505:
    case 285212721:
    case 301989937:
    case 318767153:
    case 335544369:
    case 352321585:
    case 369098801:
    case 385876017:
    case 402653233:
    case 419430449:
    case 436207665:
    case 452984881:
    case 469762097:
    case 486539313:
    case 503316529:
    case 520093745:
    case 536870961:
    case 536936497:
    case 553648177:
    case 587202609:
    case 603979825:
    case 687865905:
    case 704643121:
    case 738197553:
    case 754974769:
    case 771751985:
    case 805306417:
    case 822083633:
    case 838860849:
    case 855638065:
    case 905969713:
    case 922746929:
    case 939524145:
    case 973078577:
    case 974127153:
    case 975175729:
    case 976224305:
    case 977272881:
    case 978321457:
    case 979370033:
    case 1040187441:
    case 1077936177:
    case 1090519089:
    case 1107296305:
    case 1124073521:
    case 1140850737:
    case 1157627953:
    case 1174405169:
    case 1191182385:
    case 1207959601:
    case 1224736817:
    case 1241514033:
    case 1409286193:
    case 1426063409:
    case 1442840625:
    case 1627390001:
    case 1895825457:
      return 49;
    default:
      return type;
  }
}

std::string announcement_file_name(const std::string& announcement, const std::string& media_id) {
  pugi::xml_document document;
  if (!load_notice_document(announcement, document)) return {};
  const auto datalist = first_named(document, "datalist");
  if (!datalist) return {};
  struct Slot {
    bool file = false;
    std::string title;
  };
  std::vector<Slot> slots;
  for (auto child = datalist.first_child(); child; child = child.next_sibling()) {
    if (child.type() != pugi::node_element || std::strcmp(child.name(), "dataitem") != 0) continue;
    const auto datatype = child.attribute("datatype").as_int(0);
    const auto file = datatype == 8 || datatype == 10130;
    const auto title = element_text(child.child("datatitle"));
    if (!element_text(child.child("cdn_thumburl")).empty()) slots.push_back({});
    if (!element_text(child.child("cdn_dataurl")).empty()) slots.push_back(Slot{file, title});
  }
  for (std::size_t index = 0; index < slots.size(); ++index) {
    if (!boost::algorithm::ends_with(media_id, "_fav." + std::to_string(index))) continue;
    if (!slots[index].file || slots[index].title.empty()) return {};
    return slots[index].title;
  }
  return {};
}

std::string record_file_name(const std::vector<RecordItem>& items, const std::string& media_id) {
  for (std::size_t index = 0; index < items.size(); ++index) {
    if (!boost::algorithm::ends_with(media_id, "." + std::to_string(index))) continue;
    const auto& item = items[index];
    if ((item.datatype == 8 || item.datatype == 10130) && !item.title.empty()) return item.title;
    return {};
  }
  return {};
}

}  // namespace

int java_decode(std::string_view text, int fallback) {
  if (text.empty()) return fallback;
  std::size_t index = 0;
  bool negative = false;
  if (text[0] == '-') {
    negative = true;
    ++index;
  } else if (text[0] == '+') {
    ++index;
  }
  if (index >= text.size()) return fallback;
  int radix = 10;
  if (index + 2 <= text.size() && text[index] == '0' && (text[index + 1] == 'x' || text[index + 1] == 'X')) {
    index += 2;
    radix = 16;
  } else if (text[index] == '#') {
    ++index;
    radix = 16;
  } else if (text[index] == '0' && index + 1 < text.size()) {
    ++index;
    radix = 8;
  }
  if (index >= text.size() || text[index] == '+' || text[index] == '-') return fallback;
  unsigned long long magnitude = 0;
  for (; index < text.size(); ++index) {
    const unsigned char unit = static_cast<unsigned char>(text[index]);
    int digit = -1;
    if (unit >= '0' && unit <= '9') digit = unit - '0';
    else if (unit >= 'a' && unit <= 'f') digit = unit - 'a' + 10;
    else if (unit >= 'A' && unit <= 'F') digit = unit - 'A' + 10;
    if (digit < 0 || digit >= radix) return fallback;
    if (magnitude > (18446744073709551615ULL - static_cast<unsigned>(digit)) / static_cast<unsigned>(radix)) {
      return fallback;
    }
    magnitude = magnitude * static_cast<unsigned>(radix) + static_cast<unsigned>(digit);
  }
  if (negative) {
    if (magnitude > 2147483648ULL) return fallback;
    if (magnitude == 2147483648ULL) return static_cast<int>(-2147483648LL);
    return static_cast<int>(-static_cast<long long>(magnitude));
  }
  if (magnitude > 2147483647ULL) return fallback;
  return static_cast<int>(magnitude);
}

std::optional<std::int64_t> parse_java_number(std::string_view text, bool narrow) {
  if (text.empty()) return std::nullopt;
  std::size_t index = 0;
  bool negative = false;
  if (text[0] == '+' || text[0] == '-') {
    if (text.size() == 1) return std::nullopt;
    negative = text[0] == '-';
    index = 1;
  }
  unsigned long long magnitude = 0;
  const unsigned long long limit = narrow ? 2147483648ull : 9223372036854775808ull;
  for (; index < text.size(); ++index) {
    const unsigned char digit = static_cast<unsigned char>(text[index]);
    if (digit < '0' || digit > '9') return std::nullopt;
    const unsigned value = digit - '0';
    if (magnitude > (limit - value) / 10ull) return std::nullopt;
    magnitude = magnitude * 10ull + value;
  }
  if (!negative && magnitude == limit) return std::nullopt;
  if (negative && magnitude == limit) {
    return narrow ? std::int64_t{-2147483647 - 1} : (std::numeric_limits<std::int64_t>::min)();
  }
  const auto signed_value = static_cast<std::int64_t>(magnitude);
  return negative ? -signed_value : signed_value;
}

std::optional<int> java_integer(std::string_view text) {
  const auto parsed = parse_java_number(text, true);
  if (!parsed) return std::nullopt;
  return static_cast<int>(*parsed);
}

bool java_blank(std::string_view text) {
  for (const unsigned char unit : text) {
    if (unit > static_cast<unsigned char>(' ')) return false;
  }
  return true;
}

std::string java_trim(std::string text) {
  std::size_t begin = 0;
  while (begin < text.size() && static_cast<unsigned char>(text[begin]) <= ' ') ++begin;
  std::size_t end = text.size();
  while (end > begin && static_cast<unsigned char>(text[end - 1]) <= ' ') --end;
  return text.substr(begin, end - begin);
}

std::uint32_t java_hash(std::string_view text, const char* what) {
  std::uint32_t hash = 0;
  const auto* cursor = reinterpret_cast<const unsigned char*>(text.data());
  const auto* end = cursor + text.size();
  auto unit = [&](std::uint32_t value) { hash = hash * 31u + value; };
  while (cursor < end) {
    const unsigned char lead = *cursor++;
    char32_t code = 0;
    int need = 0;
    if (lead < 0x80) {
      code = lead;
    } else if ((lead & 0xE0) == 0xC0) {
      code = lead & 0x1F;
      need = 1;
    } else if ((lead & 0xF0) == 0xE0) {
      code = lead & 0x0F;
      need = 2;
    } else if ((lead & 0xF8) == 0xF0) {
      code = lead & 0x07;
      need = 3;
    } else {
      throw std::runtime_error(std::string(what) + " is not valid UTF-8");
    }
    for (int extra = 0; extra < need; ++extra) {
      require(cursor < end && (*cursor & 0xC0) == 0x80, std::string(what) + " is not valid UTF-8");
      code = (code << 6) | (*cursor++ & 0x3F);
    }
    require(code <= 0x10FFFF && (code < 0xD800 || code > 0xDFFF), std::string(what) + " is not valid UTF-8");
    if (code <= 0xFFFF) {
      unit(static_cast<std::uint32_t>(code));
    } else {
      code -= 0x10000;
      unit(0xD800u + static_cast<std::uint32_t>(code >> 10));
      unit(0xDC00u + static_cast<std::uint32_t>(code & 0x3FF));
    }
  }
  return hash;
}

std::size_t java_utf16_length(std::string_view text) {
  std::size_t units = 0;
  const auto* cursor = reinterpret_cast<const unsigned char*>(text.data());
  const auto* end = cursor + text.size();
  while (cursor < end) {
    const unsigned char lead = *cursor++;
    int need = 0;
    char32_t code = lead;
    if (lead >= 0x80 && (lead & 0xE0) == 0xC0) {
      need = 1;
      code = lead & 0x1F;
    } else if ((lead & 0xF0) == 0xE0) {
      need = 2;
      code = lead & 0x0F;
    } else if ((lead & 0xF8) == 0xF0) {
      need = 3;
      code = lead & 0x07;
    } else if (lead >= 0x80) {
      ++units;
      continue;
    }
    bool ok = need == 0;
    for (int extra = 0; extra < need; ++extra) {
      if (cursor >= end || (*cursor & 0xC0) != 0x80) {
        ok = false;
        break;
      }
      code = (code << 6) | (*cursor++ & 0x3F);
      ok = true;
    }
    if (!ok) {
      ++units;
      continue;
    }
    units += code > 0xFFFF ? 2 : 1;
  }
  return units;
}

bool trimmed_null(std::string_view text) {
  std::u16string units;
  each_utf16(text, [&](char32_t unit) { units.push_back(static_cast<char16_t>(unit)); });
  std::size_t begin = 0;
  std::size_t end = units.size();
  while (begin < end && kotlin_space(units[begin])) ++begin;
  while (end > begin && kotlin_space(units[end - 1])) --end;
  if (begin == end) return true;
  if (end - begin != 4) return false;
  return units[begin] == u'n' && units[begin + 1] == u'u' && units[begin + 2] == u'l' && units[begin + 3] == u'l';
}

std::string xml_escape(std::string_view text) {
  std::u16string units;
  each_utf16(text, [&](char32_t unit) { units.push_back(static_cast<char16_t>(unit)); });
  std::string out;
  for (std::size_t index = 0; index < units.size(); ++index) {
    const auto unit = units[index];
    const char* entity = nullptr;
    switch (unit) {
      case u'<': entity = "&lt;"; break;
      case u'>': entity = "&gt;"; break;
      case u'"': entity = "&quot;"; break;
      case u'\'': entity = "&apos;"; break;
      case u'&': entity = "&amp;"; break;
      case u'\r': entity = "&#x0D;"; break;
      case u'\n': entity = "&#x0A;"; break;
      case u' ': entity = "&#x20;"; break;
      case u'\t': entity = "&#x09;"; break;
      default: break;
    }
    if (entity != nullptr) {
      out += entity;
      continue;
    }
    if (index + 1 == units.size() && unit >= 0xD800 && unit <= 0xDBFF) continue;
    if (unit >= 0xD800 && unit <= 0xDBFF && index + 1 < units.size() && units[index + 1] >= 0xDC00 &&
        units[index + 1] <= 0xDFFF) {
      const char32_t code = 0x10000 + (((static_cast<char32_t>(unit) - 0xD800) << 10) |
                                       (static_cast<char32_t>(units[index + 1]) - 0xDC00));
      out.push_back(static_cast<char>(0xF0 | (code >> 18)));
      out.push_back(static_cast<char>(0x80 | ((code >> 12) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
      ++index;
      continue;
    }
    append_unit(out, unit);
  }
  return out;
}

std::string cdata_text(std::string_view text) {
  std::string body;
  for (std::size_t index = 0; index < text.size();) {
    if (text.compare(index, 3, "]]>") == 0) {
      body += "]]]]><![CDATA[>";
      index += 3;
    } else {
      body.push_back(text[index]);
      ++index;
    }
  }
  return "<![CDATA[" + body + "]]>";
}

bool load_xml(std::string_view text, pugi::xml_document& document) {
  const auto start = text.find('<');
  if (start == std::string_view::npos) return false;
  const auto body = text.substr(start);
  return static_cast<bool>(document.load_buffer(body.data(), body.size(), pugi::parse_default));
}

pugi::xml_node first_named(pugi::xml_node node, const char* name) {
  if (node.type() == pugi::node_element && std::strcmp(node.name(), name) == 0) return node;
  for (auto child = node.first_child(); child; child = child.next_sibling()) {
    if (const auto found = first_named(child, name)) return found;
  }
  return {};
}

std::string element_text(const pugi::xml_node& node) { return std::string(node.text().get()); }

std::string joined_text(const pugi::xml_node& node) {
  std::string out;
  for (auto child = node.first_child(); child; child = child.next_sibling()) {
    if (child.type() == pugi::node_pcdata || child.type() == pugi::node_cdata) out += child.value();
  }
  return out;
}

std::string app_body_xml(const std::string& text) {
  const auto colon = group_sender_colon(text);
  if (colon < 0) return text;
  auto padded = text + " ";
  return boost::algorithm::trim_copy(padded.substr(static_cast<std::size_t>(colon) + 2));
}

std::string strip_dotdot(std::string text) {
  std::string previous;
  do {
    previous = text;
    boost::algorithm::replace_all(text, "../", "");
    boost::algorithm::replace_all(text, "..\\", "");
  } while (text != previous);
  return text;
}

AppFields read_app(const pugi::xml_node& app) {
  AppFields fields;
  fields.type = child_int(app, "type");
  const auto appid = app.attribute("appid");
  fields.appid_present = static_cast<bool>(appid);
  if (fields.appid_present) fields.appid = appid.value();
  if (fields.type == 21) {
    fields.show = child_int(app.child("hardwareinfo"), "hardwareshowtype");
  } else if (fields.type == 2001) {
    fields.show = child_int(app.child("wcpayinfo"), "innertype");
  } else {
    fields.show = child_int(app, "showtype");
  }
  fields.item_show = child_int(app.child("mmreader").child("category").child("item"), "itemshowtype");
  if (fields.item_show == 5) fields.item_show = 0;
  fields.template_show = child_int(app.child("mmreader").child("template_detail"), "template_show_type");
  const auto weapp = app.child("weappinfo");
  fields.weapp = java_decode(weapp.child("type").text().get(), 0);
  fields.weapp_dynamic =
      java_decode(weapp.child("wadynamicpageinfo").child("shouldUseDynamicPage").text().get(), 0) == 1;
  const auto updatable = weapp.child("waupdatablemsginfov3");
  fields.weapp_updatable = java_decode(updatable.child("shoulduseupdatablemsg").text().get(), 0) == 1;
  fields.weapp_chattool = java_decode(updatable.child("shouldusechattoolmsg").text().get(), 0) == 1;
  const auto brand = app.child("mmbrandmpvideo");
  const std::string mpurl = brand.child("mpurl").text().get();
  const std::string videourl = brand.child("videourl").text().get();
  fields.mp_video = !mpurl.empty() && !videourl.empty();
  fields.finder_type = java_decode(app.child("finder").child("type").text().get(), -1);
  fields.bubble = child_int(app.child("wcpayinfo"), "bubbletype");
  fields.newaa = child_int(app.child("wcpayinfo").child("newaa"), "newaatype");
  return fields;
}

int stored_app_type(const AppFields& app) {
  const int type = app.type;
  if (type == 76) return 1040187441;
  if (type == 92) return 1409286193;
  if (type == 93) return 1426063409;
  if (type == 118) return 1442840625;
  if (type == 133) return 1476395057;
  if (type == 3 && (app.appid == "wx5aa333606550dfd5" || app.appid == "wx485a97c844086dc9")) return 1040187441;
  if (type == 116) return 1191182385;
  if (type == 41) return 1124073521;
  if (app.item_show == 4 || app.template_show != 0) return 318767153;
  if (type == 2001) {
    if (app.show == 1 || app.bubble == 1) return 469762097;
    return app.newaa == 4 ? 503316529 : 436207665;
  }
  if (type == 2002) return 536870961;
  if (type == 2003) return 536936497;
  if (type == 2004) return 49;
  if (type == 66) return 905969713;
  if (app.show == 1) return type == 21 ? -1879048185 : 285212721;
  if (app.show == 2) return type == 21 ? -1879048183 : 301989937;
  if (app.show == 3) return type == 21 ? -1879048176 : -1879048189;
  if (app.show == 4) return type == 21 ? -1879048183 : -1879048190;
  if (app.show == 5) return -1879048191;
  if (app.show == 17) return -1879048186;
  switch (type) {
    case 1: return 16777265;
    case 2: return 268435505;
    case 6:
    case 74:
    case 130:
    case 131: return 1090519089;
    case 8: return 1048625;
    case 10: return 335544369;
    case 13: return 369098801;
    case 16: return 452984881;
    case 17: return -1879048186;
    case 20: return 402653233;
    case 33:
    case 36:
      if (app.weapp_dynamic && (app.weapp == 2 || app.weapp == 3)) return 553648177;
      if ((app.weapp_updatable || app.weapp_chattool) && app.weapp == 3) return 587202609;
      return 49;
    case 54: return app.mp_video ? 486539313 : 49;
    case 75:
      switch (app.finder_type) {
        case 2: return 1057030193;
        case 3: return 1023541297;
        case 4:
        case 5: return 1023606833;
        case 6: return 1023672369;
        case 100000000: return 1023475761;
        default: return 49;
      }
    case 34: return 520093745;
    case 46: return 687865905;
    case 47: return 704643121;
    case 48: return 738197553;
    case 50: return 771751985;
    case 51: return 754974769;
    case 52: return 788529201;
    case 53: return 805306417;
    case 57: return 822083633;
    case 59: return 838860849;
    case 60: return 855638065;
    case 62: return 922746929;
    case 63: return 973078577;
    case 65: return 989855793;
    case 69: return 939524145;
    case 72: return 1006633009;
    case 73: return 956301361;
    case 77: return 1074790449;
    case 80: return 1075839025;
    case 81: return 1076887601;
    case 82: return 974127153;
    case 87: return 1107296305;
    case 88: return 975175729;
    case 89: return 1078984753;
    case 94: return 976224305;
    case 95: return 1080033329;
    case 96: return 977272881;
    case 101: return 1140850737;
    case 105: return 1157627953;
    case 106: return 1174405169;
    case 109: return 1627390001;
    case 111: return 978321457;
    case 112: return 1081081905;
    case 113: return 979370033;
    case 114: return 1895825457;
    case 115: return -2130706383;
    case 119: return 1207959601;
    case 120: return 1224736817;
    case 124: return -2113929167;
    case 126: return -2097151951;
    case 128: return -2080374735;
    case 129: return 1241514033;
    case 2000:
    case 2011: return 419430449;
    case 671088689: return 671088689;
    default: return 49;
  }
}

bool is_stored_app_type(int stored_type) {
  switch (stored_type) {
    case 1057030193:
    case 1023541297:
    case 1023606833:
    case 1023672369:
    case 1023475761:
      return true;
    default:
      return storage_family(stored_type) == 49;
  }
}

bool is_file_app_type(int app_type) { return app_type == 6 || app_type == 74 || app_type == 130 || app_type == 131; }

std::vector<RecordItem> parse_record_items(const std::string& xml) {
  std::vector<RecordItem> items;
  if (java_blank(xml) || xml.find('<') == std::string::npos) return items;
  pugi::xml_document document;
  if (!document.load_string(xml.c_str(), kNoticeFlags)) return items;
  const auto datalist = first_named(document, "datalist");
  if (!datalist) return items;
  int index = 0;
  for (auto child = datalist.first_child(); child; child = child.next_sibling(), ++index) {
    if (child.type() != pugi::node_element || std::strcmp(child.name(), "dataitem") != 0) continue;
    RecordItem item;
    item.datatype = child.attribute("datatype").as_int(0);
    item.data_id = child.attribute("dataid").as_string();
    if (item.data_id.empty()) item.data_id = std::to_string(index);
    item.title = element_text(child.child("datatitle"));
    item.format = element_text(child.child("datafmt"));
    items.push_back(std::move(item));
  }
  return items;
}

std::string saved_xml(const pugi::xml_document& document) {
  std::ostringstream output;
  document.save(output, "", kXmlSave);
  auto text = output.str();
  while (!text.empty() && (text.back() == '\n' || text.back() == '\r')) text.pop_back();
  return text;
}

bool load_notice_document(const std::string& announcement, pugi::xml_document& document) {
  auto load = [&](const std::string& xml) {
    return xml.find('<') != std::string::npos && document.load_string(xml.c_str(), kNoticeFlags);
  };
  if (load(announcement) && first_named(document, "datalist")) return true;
  pugi::xml_document wrapper;
  const auto wrapped = "<r>" + announcement + "</r>";
  if (!wrapper.load_string(wrapped.c_str(), kNoticeFlags)) return false;
  const std::string decoded(joined_text(wrapper.child("r")));
  return load(decoded) && static_cast<bool>(first_named(document, "datalist"));
}

bool write_announcement(std::string& content, const std::string& inner) {
  const auto start = content.find('<');
  if (start == std::string::npos) return false;
  pugi::xml_document message;
  if (!message.load_buffer(content.data() + start, content.size() - start, pugi::parse_default)) return false;
  auto announcement = message.child("msg").child("appmsg").child("announcement");
  if (!announcement) return false;
  while (announcement.first_child()) announcement.remove_child(announcement.first_child());
  announcement.append_child(pugi::node_pcdata).set_value(inner.c_str());
  content.replace(start, std::string::npos, saved_xml(message));
  return true;
}

std::string chat_file_name(const BackupMessage& message, const MediaBlob& blob) {
  if (message.content.find('<') == std::string::npos) return {};
  auto xml = message.content;
  if (is_group_name(message.from)) xml = app_body_xml(xml);
  pugi::xml_document document;
  if (!load_xml(xml, document)) return {};
  const auto app = document.child("msg").child("appmsg");
  if (!app) return {};
  const auto app_type = read_app(app).type;
  if (app_type == 19 || app_type == 24) {
    if (blob.media_type != 7 && blob.media_type != 8) return {};
    return record_file_name(parse_record_items(element_text(app.child("recorditem"))), blob.media_id);
  }
  if (app_type == 87) {
    if (blob.media_type != 7 && blob.media_type != 8) return {};
    return announcement_file_name(element_text(app.child("announcement")), blob.media_id);
  }
  if (!is_file_app_type(app_type) || (blob.media_type != 6 && blob.media_type != 7 && blob.media_type != 8)) return {};
  auto title = strip_dotdot(element_text(app.child("title")));
  if (app_type == 130 || app_type == 131) {
    const auto filename = element_text(app.child("appattach").child("filename"));
    if (!filename.empty()) title = filename;
  }
  if (title.empty()) return {};
  return title;
}
