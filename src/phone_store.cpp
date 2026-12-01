#include "phone_store.hpp"

#include "common.hpp"
#include "phone_row.hpp"
#include "twx_xml.hpp"

#include <SQLiteCpp/SQLiteCpp.h>
#include <boost/nowide/fstream.hpp>
#include <fmt/format.h>
#include <spdlog/spdlog.h>

#include <algorithm>
#include <cstdint>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

constexpr const char* kCoreSchema = R"sql(
CREATE TABLE message (
  msgId INTEGER PRIMARY KEY,
  msgSvrId INTEGER,
  type INTEGER,
  status INTEGER,
  isSend INTEGER,
  isShowTimer INTEGER,
  createTime INTEGER,
  talker TEXT,
  content TEXT DEFAULT '',
  imgPath TEXT,
  reserved TEXT,
  lvbuffer BLOB,
  talkerId INTEGER,
  transContent TEXT DEFAULT '',
  transBrandWording TEXT DEFAULT '',
  bizClientMsgId TEXT DEFAULT '',
  bizChatId INTEGER DEFAULT -1,
  bizChatUserId TEXT DEFAULT '',
  msgSeq INTEGER,
  flag INTEGER DEFAULT 0,
  solitaireFoldInfo BLOB,
  historyId TEXT
);
CREATE TABLE bottlemessage (
  msgId INTEGER PRIMARY KEY, msgSvrId INTEGER, type INT, status INT, isSend INT,
  isShowTimer INTEGER, createTime INTEGER, talker TEXT, content TEXT, imgPath TEXT,
  reserved TEXT, lvbuffer BLOB, transContent TEXT, transBrandWording TEXT
);
CREATE TABLE qmessage (
  msgId INTEGER PRIMARY KEY, msgSvrId INTEGER, type INT, status INT, isSend INT,
  isShowTimer INTEGER, createTime INTEGER, talker TEXT, content TEXT, imgPath TEXT,
  reserved TEXT, lvbuffer BLOB, transContent TEXT, transBrandWording TEXT
);
CREATE TABLE tmessage (
  msgId INTEGER PRIMARY KEY, msgSvrId INTEGER, type INT, status INT, isSend INT,
  isShowTimer INTEGER, createTime INTEGER, talker TEXT, content TEXT, imgPath TEXT,
  reserved TEXT, lvbuffer BLOB, transContent TEXT, transBrandWording TEXT
);
CREATE TABLE appbrandmessage (
  msgId INTEGER PRIMARY KEY, msgSvrId INTEGER, type INT, status INT, isSend INT,
  isShowTimer INTEGER, createTime INTEGER, talker TEXT, content TEXT, imgPath TEXT,
  reserved TEXT, lvbuffer BLOB, transContent TEXT, transBrandWording TEXT
);
CREATE TABLE appbrandnotifymessage (
  msgId INTEGER PRIMARY KEY, msgSvrId INTEGER, type INT, status INT, isSend INT,
  isShowTimer INTEGER, createTime INTEGER, talker TEXT, content TEXT, imgPath TEXT,
  reserved TEXT, lvbuffer BLOB, transContent TEXT, transBrandWording TEXT
);
CREATE TABLE bizchatmessage (
  msgId INTEGER PRIMARY KEY, msgSvrId INTEGER, type INT, status INT, isSend INT,
  isShowTimer INTEGER, createTime INTEGER, talker TEXT, content TEXT, imgPath TEXT,
  reserved TEXT, lvbuffer BLOB, transContent TEXT, transBrandWording TEXT,
  bizChatId INTEGER DEFAULT -1, bizChatUserId TEXT, talkerId INTEGER, bizClientMsgId TEXT
);
CREATE TABLE textstatusmessage (
  msgId INTEGER PRIMARY KEY, msgSvrId INTEGER, type INT, status INT, isSend INT,
  isShowTimer INTEGER, createTime INTEGER, talker TEXT, content TEXT, imgPath TEXT,
  reserved TEXT, lvbuffer BLOB, transContent TEXT, transBrandWording TEXT,
  talkerId INTEGER, bizClientMsgId TEXT, bizChatId INTEGER DEFAULT -1, bizChatUserId TEXT,
  msgSeq INTEGER, flag INT, solitaireFoldInfo BLOB, historyId TEXT
);
CREATE TABLE rcontact (
  username TEXT DEFAULT '' PRIMARY KEY,
  alias TEXT DEFAULT '',
  conRemark TEXT DEFAULT '',
  domainList TEXT DEFAULT '',
  nickname TEXT DEFAULT '',
  pyInitial TEXT DEFAULT '',
  quanPin TEXT DEFAULT '',
  showHead INTEGER DEFAULT 0,
  type INTEGER DEFAULT 0,
  uiType INTEGER DEFAULT 0,
  weiboFlag INTEGER DEFAULT 0,
  weiboNickname TEXT DEFAULT '',
  conRemarkPYFull TEXT DEFAULT '',
  conRemarkPYShort TEXT DEFAULT '',
  lvbuff BLOB,
  verifyFlag INTEGER DEFAULT 0,
  encryptUsername TEXT DEFAULT '',
  chatroomFlag INTEGER,
  deleteFlag INTEGER DEFAULT 0,
  contactLabelIds TEXT DEFAULT '',
  descWordingId TEXT DEFAULT '',
  openImAppid TEXT,
  sourceExtInfo TEXT,
  ticket TEXT DEFAULT '',
  usernameFlag INTEGER DEFAULT 0,
  contactExtra BLOB,
  createTime INTEGER DEFAULT 0
);
CREATE TABLE rconversation (
  msgCount INTEGER DEFAULT 0,
  username TEXT DEFAULT '' PRIMARY KEY,
  unReadCount INTEGER DEFAULT 0,
  chatmode INTEGER DEFAULT 0,
  status INTEGER DEFAULT 0,
  isSend INTEGER DEFAULT 0,
  conversationTime INTEGER DEFAULT 0,
  content TEXT DEFAULT '',
  msgType TEXT DEFAULT '',
  customNotify TEXT DEFAULT '',
  showTips INTEGER DEFAULT 0,
  flag INTEGER DEFAULT 0,
  digest TEXT DEFAULT '',
  digestUser TEXT DEFAULT '',
  hasTrunc INTEGER DEFAULT 0,
  parentRef TEXT,
  attrflag INTEGER DEFAULT 0,
  editingMsg TEXT DEFAULT '',
  atCount INTEGER DEFAULT 0,
  sightTime INTEGER DEFAULT 0,
  unReadMuteCount INTEGER DEFAULT 0,
  lastSeq INTEGER,
  UnDeliverCount INTEGER,
  UnReadInvite INTEGER,
  firstUnDeliverSeq INTEGER,
  editingQuoteMsgId INTEGER DEFAULT 0,
  hasTodo INTEGER DEFAULT 0,
  hbMarkRed INTEGER DEFAULT 0,
  remitMarkRed INTEGER DEFAULT 0,
  hasSpecialFollow INTEGER DEFAULT 0
);
CREATE TABLE rbottleconversation (
  msgCount INTEGER DEFAULT 0,
  username TEXT DEFAULT '' PRIMARY KEY,
  unReadCount INTEGER DEFAULT 0,
  chatmode INTEGER DEFAULT 0,
  status INTEGER DEFAULT 0,
  isSend INTEGER DEFAULT 0,
  conversationTime INTEGER DEFAULT 0,
  content TEXT DEFAULT '',
  msgType TEXT DEFAULT '',
  customNotify TEXT DEFAULT '',
  showTips INTEGER DEFAULT 0,
  flag INTEGER DEFAULT 0,
  digest TEXT DEFAULT '',
  digestUser TEXT DEFAULT '',
  hasTrunc INTEGER DEFAULT 0,
  parentRef TEXT,
  attrflag INTEGER DEFAULT 0,
  editingMsg TEXT DEFAULT '',
  atCount INTEGER DEFAULT 0,
  sightTime INTEGER DEFAULT 0,
  unReadMuteCount INTEGER DEFAULT 0,
  lastSeq INTEGER,
  UnDeliverCount INTEGER,
  UnReadInvite INTEGER,
  firstUnDeliverSeq INTEGER,
  editingQuoteMsgId INTEGER DEFAULT 0,
  hasTodo INTEGER DEFAULT 0,
  hbMarkRed INTEGER DEFAULT 0,
  remitMarkRed INTEGER DEFAULT 0,
  hasSpecialFollow INTEGER DEFAULT 0
);
CREATE TABLE ImgInfo2 (
  id INTEGER PRIMARY KEY,
  msgSvrId INTEGER,
  "offset" INTEGER,
  totalLen INTEGER,
  bigImgPath TEXT,
  thumbImgPath TEXT,
  createtime INTEGER,
  msglocalid INTEGER,
  status INTEGER,
  nettimes INTEGER,
  reserved1 INTEGER,
  reserved2 INTEGER,
  reserved3 TEXT,
  reserved4 TEXT,
  hashdthumb INTEGER DEFAULT 0,
  iscomplete INTEGER DEFAULT 1,
  origImgMD5 TEXT,
  compressType INTEGER DEFAULT 0,
  midImgPath TEXT,
  forwardType INTEGER DEFAULT 0,
  hevcPath TEXT,
  sendImgType INTEGER DEFAULT 0,
  originSourceMd5 TEXT,
  msgTalker TEXT
);
CREATE TABLE voiceinfo (
  FileName TEXT PRIMARY KEY,
  User TEXT,
  MsgId INTEGER,
  NetOffset INTEGER,
  FileNowSize INTEGER,
  TotalLen INTEGER,
  Status INTEGER,
  CreateTime INTEGER,
  LastModifyTime INTEGER,
  ClientId TEXT,
  VoiceLength INTEGER,
  MsgLocalId INTEGER,
  Human TEXT,
  reserved1 INTEGER,
  reserved2 TEXT,
  MsgSource TEXT,
  MsgFlag INTEGER,
  MsgSeq INTEGER,
  MasterBufId INTEGER,
  checksum INTEGER DEFAULT 0,
  VoiceFlag INTEGER DEFAULT 0,
  VoiceInfoExt BLOB,
  MsgTalker TEXT
);
CREATE TABLE videoinfo2 (
  filename TEXT PRIMARY KEY,
  clientid TEXT,
  msgsvrid INTEGER,
  netoffset INTEGER,
  filenowsize INTEGER,
  totallen INTEGER,
  thumbnetoffset INTEGER,
  thumblen INTEGER,
  status INTEGER,
  createtime INTEGER,
  lastmodifytime INTEGER,
  downloadtime INTEGER,
  videolength INTEGER,
  msglocalid INTEGER,
  nettimes INTEGER,
  cameratype INTEGER,
  user TEXT,
  human TEXT,
  reserved1 INTEGER,
  reserved2 INTEGER,
  reserved3 TEXT,
  reserved4 TEXT,
  videofuncflag INTEGER,
  masssendid INTEGER,
  masssendlist TEXT,
  videomd5 TEXT,
  streamvideo BLOB,
  statextstr TEXT,
  downloadscene INTEGER,
  mmsightextinfo BLOB,
  preloadsize INTEGER,
  videoformat INTEGER,
  forward_msg_local_id INTEGER,
  msg_uuid TEXT,
  share_app_info TEXT,
  origin_file_name TEXT,
  had_clicked_video INTEGER,
  media_id TEXT,
  media_flag TEXT,
  video_path TEXT,
  media_cdnid TEXT,
  video_wxa_info BLOB,
  weapp_source_username TEXT,
  msg_talker TEXT,
  forward_msg_talker TEXT
);
CREATE TABLE appattach (
  appId TEXT,
  sdkVer INTEGER,
  mediaSvrId TEXT,
  mediaId TEXT,
  clientAppDataId TEXT,
  type INTEGER,
  totalLen INTEGER,
  "offset" INTEGER,
  status INTEGER,
  isUpload INTEGER,
  createTime INTEGER,
  lastModifyTime INTEGER,
  fileFullPath TEXT,
  fullXml TEXT,
  msgInfoId INTEGER,
  netTimes INTEGER,
  isUseCdn INTEGER,
  signature TEXT,
  fakeAeskey TEXT,
  fakeSignature TEXT,
  msgInfoTalker TEXT
);
CREATE INDEX IF NOT EXISTS messageIdIndex ON message ( msgId );
CREATE INDEX IF NOT EXISTS messageSvrIdIndex ON message ( msgSvrId );
CREATE INDEX IF NOT EXISTS messageSendCreateTimeIndex ON message ( status,isSend,createTime );
CREATE INDEX IF NOT EXISTS messageCreateTimeIndex ON message ( createTime );
CREATE INDEX IF NOT EXISTS  messageCreateTaklerTypeTimeIndex ON message ( talker,type,createTime );
CREATE INDEX IF NOT EXISTS  messageTalkerStatusIndex ON message ( talker,status );
CREATE INDEX IF NOT EXISTS  messageTalkerCreateTimeIsSendIndex ON message ( talker,isSend,createTime );
CREATE INDEX IF NOT EXISTS  messageCreateTaklerTimeIndex ON message ( talker,createTime );
CREATE INDEX IF NOT EXISTS  messageTalkerSvrIdIndex ON message ( talker,msgSvrId );
CREATE INDEX IF NOT EXISTS messageTalkerIdTypeIndex ON message ( talkerId,type );
CREATE INDEX IF NOT EXISTS messageTalkerTypeIndex ON message ( talker,type );
CREATE INDEX IF NOT EXISTS messagemessageTalkerMsgSeqIndex ON message ( talker,msgSeq );
CREATE INDEX IF NOT EXISTS messagemessageTalkerFlagMsgSeqIndex ON message ( talker,flag,msgSeq );
CREATE INDEX IF NOT EXISTS  serverImgInfoIndex ON ImgInfo2 ( msgSvrId );
CREATE INDEX IF NOT EXISTS  serverImgInfoHdIndex ON ImgInfo2 ( reserved1 );
CREATE INDEX IF NOT EXISTS  msgLocalIdIndex ON ImgInfo2 ( msglocalid );
CREATE INDEX IF NOT EXISTS iscomplete_index ON ImgInfo2 ( iscomplete );
CREATE INDEX IF NOT EXISTS origImgMD5_index ON ImgInfo2 ( origImgMD5 );
CREATE INDEX IF NOT EXISTS voiceinfomsgidindex ON voiceinfo ( MsgId );
CREATE UNIQUE INDEX IF NOT EXISTS voiceinfouniqueindex ON voiceinfo ( FileName );
CREATE INDEX IF NOT EXISTS voice_unfinish_info_index ON voiceinfo ( Status,User,CreateTime );
CREATE INDEX IF NOT EXISTS voice_union_msgid_talker_index ON voiceinfo ( MsgId,MsgTalker );
CREATE INDEX IF NOT EXISTS voice_union_msglocalid_talker_index ON voiceinfo ( MsgLocalId,MsgTalker );
CREATE INDEX IF NOT EXISTS videoinfo2video_status_index ON videoinfo2 ( status,downloadtime );
CREATE INDEX IF NOT EXISTS videoinfo2massSendIdIndex ON videoinfo2 ( masssendid );
CREATE INDEX IF NOT EXISTS videoinfo2LastModifyTimeIndex ON videoinfo2 ( lastmodifytime );
CREATE INDEX IF NOT EXISTS  videoinfo2_MediaIdIndex ON videoinfo2 ( media_id );
CREATE TABLE IF NOT EXISTS  VideoHash  (size int , CreateTime long, hash text ,  cdnxml text, orgpath text);
CREATE TABLE IF NOT EXISTS ChatroomNoticeAttachIndex (
  msgId LONG,
  dataId TEXT,
  dataPath TEXT,
  thumbPath TEXT,
  size LONG
);
CREATE TABLE IF NOT EXISTS EmojiInfo (
  md5 TEXT PRIMARY KEY COLLATE NOCASE, svrid TEXT, catalog INTEGER, type INTEGER, size INTEGER,
  start INTEGER, state INTEGER, name TEXT, content TEXT, reserved1 TEXT, reserved2 TEXT,
  reserved3 INTEGER, reserved4 INTEGER, app_id TEXT, groupId TEXT default '', lastUseTime LONG,
  framesInfo TEXT default '', idx INTEGER default '0', temp INTEGER default '0', source INTEGER default '0',
  needupload INTEGER default '0', designerID TEXT, thumbUrl TEXT, cdnUrl TEXT, encrypturl TEXT,
  aeskey TEXT, width INTEGER default '0', height INTEGER default '0', externUrl TEXT, externMd5 TEXT,
  activityid TEXT, tpurl TEXT, tpauthkey TEXT, wxamMd5 TEXT, attachedText TEXT,
  captureStatus INTEGER default '0', attachedEmojiMD5 BLOB default '', imitateMd5 TEXT,
  captureUploadErrCode INTEGER default '0', captureUploadCounter INTEGER default '0', captureEnterTime LONG,
  lensId TEXT, attachTextColor TEXT, captureScene INTEGER, attr TEXT, linkId TEXT, meanings TEXT,
  isOcrProcessed INTEGER default '0', custom_meaning TEXT, emojiFlag LONG default '0', storeUnique INTEGER default '0'
);
CREATE INDEX IF NOT EXISTS emojiinfogrouptempindex on EmojiInfo ( groupId,temp );
CREATE INDEX IF NOT EXISTS emojiinfogatalogindex on EmojiInfo ( catalog );
)sql";

void append_plugin_message_table(std::string& sql, const char* name) {
  sql += fmt::format(R"sql(
CREATE TABLE {0} (
  msgId LONG PRIMARY KEY, msgSvrId LONG, type INTEGER, status INTEGER, isSend INTEGER,
  isShowTimer INTEGER, createTime LONG, talker TEXT, content TEXT DEFAULT '', imgPath TEXT,
  reserved TEXT, lvbuffer BLOB, talkerId INTEGER, transContent TEXT DEFAULT '',
  transBrandWording TEXT DEFAULT '', bizClientMsgId TEXT DEFAULT '', bizChatId LONG DEFAULT '-1',
  bizChatUserId TEXT DEFAULT '', msgSeq LONG, flag INTEGER DEFAULT '0',
  fromUsername TEXT, toUsername TEXT, extInfo BLOB
);
CREATE INDEX IF NOT EXISTS {0}SvrIdIndex ON {0} ( msgSvrId );
CREATE INDEX IF NOT EXISTS {0}TalkerIndex ON {0} ( talker );
CREATE INDEX IF NOT EXISTS {0}TalkerStatusIndex ON {0} ( talker,status );
CREATE INDEX IF NOT EXISTS {0}CreateTimeIndex ON {0} ( createTime );
CREATE INDEX IF NOT EXISTS {0}CreateTalkerTimeIndex ON {0} ( talker,createTime );
CREATE INDEX IF NOT EXISTS {0}SendCreateTimeIndex ON {0} ( status,isSend,createTime );
CREATE INDEX IF NOT EXISTS {0}TalkerTypeIndex ON {0} ( talker,type );
)sql",
                     name);
}

void append_plugin_image_table(std::string& sql, const char* name) {
  sql += fmt::format(R"sql(
CREATE TABLE IF NOT EXISTS {0} (
  id INTEGER PRIMARY KEY, msgSvrId LONG, offset INT, totalLen INT, bigImgPath TEXT, thumbImgPath TEXT,
  createtime INT, msglocalid INT, status INT, nettimes INT, reserved1 int, reserved2 int, reserved3 text,
  reserved4 text, hashdthumb int DEFAULT 0, iscomplete INT DEFAULT 1, origImgMD5 TEXT, compressType INT DEFAULT 0,
  midImgPath TEXT, forwardType INT DEFAULT 0, hevcPath TEXT, sendImgType INT DEFAULT 0, originSourceMd5 TEXT,
  msgTalker TEXT
);
CREATE INDEX IF NOT EXISTS {0}serverImgInfoIndex ON {0} ( msgSvrId );
CREATE INDEX IF NOT EXISTS {0}serverImgInfoHdIndex ON {0} ( reserved1 );
CREATE INDEX IF NOT EXISTS {0}msgLocalIdIndex ON {0} ( msglocalid );
CREATE INDEX IF NOT EXISTS {0}iscomplete_index ON {0} ( iscomplete );
CREATE INDEX IF NOT EXISTS {0}origImgMD5_index ON {0} ( origImgMD5 );
)sql",
                     name);
}

void append_plugin_video_table(std::string& sql, const char* name) {
  sql += fmt::format(R"sql(
CREATE TABLE IF NOT EXISTS {0} (
  filename text PRIMARY KEY, clientid text, msgsvrid int, netoffset int, filenowsize int, totallen int,
  thumbnetoffset int, thumblen int, status int, createtime long, lastmodifytime long, downloadtime long,
  videolength int, msglocalid int, nettimes int, cameratype int, user text, human text, reserved1 int,
  reserved2 int, reserved3 text, reserved4 text, videofuncflag int, masssendid long, masssendlist text,
  videomd5 text, streamvideo byte[], statextstr text, downloadscene int, mmsightextinfo byte[],
  preloadsize int, videoformat int, forward_msg_local_id int, msg_uuid text, share_app_info text,
  origin_file_name text, had_clicked_video int, media_id text, media_flag text, video_path text,
  media_cdnid text, video_wxa_info BLOB, weapp_source_username text, msg_talker text, forward_msg_talker text
);
CREATE INDEX IF NOT EXISTS {0}video_status_index ON {0} ( status,downloadtime );
CREATE INDEX IF NOT EXISTS {0}massSendIdIndex ON {0} ( masssendid );
CREATE INDEX IF NOT EXISTS {0}LastModifyTimeIndex ON {0} ( lastmodifytime );
CREATE TABLE IF NOT EXISTS {0}VideoHash (size int, CreateTime long, hash text, cdnxml text, orgpath text);
CREATE INDEX IF NOT EXISTS {0}VideoHashSizeIndex ON VideoHash ( size );
CREATE INDEX IF NOT EXISTS {0}VideoHashTimeIndex ON VideoHash ( CreateTime );
CREATE INDEX IF NOT EXISTS {0}_MediaIdIndex ON {0} ( media_id );
)sql",
                     name);
}

std::string phone_schema_sql() {
  std::string sql(kCoreSchema);
  for (const char* name : {"findermessage006", "gamelifemessage", "bizfansmessage", "picfansmsg"}) {
    append_plugin_message_table(sql, name);
  }
  for (const char* name : {"finder_img_info_table", "gamelife_img_info_table", "bizfans_img_info_table",
                           "w1w_img_info_table", "biz_photo_fans_img_info_table"}) {
    append_plugin_image_table(sql, name);
  }
  for (const char* name : {"bizfansvideoinfo", "textstatusvideoinfo", "gamelifevideoinfo", "findervideoinfo",
                           "zhugemsgvideoinfo", "bizphotofansvideoinfo"}) {
    append_plugin_video_table(sql, name);
  }
  return sql;
}

struct ConversationRow {
  bool have = false;
  bool bottle = false;
  std::int64_t create_ms = 0;
  std::int64_t conversation_time = 0;
  int type = 0;
  int status = 0;
  int is_send = 0;
  int unread = 0;
  std::string content;
};

struct AssignClock {
  bool seen_any = false;
  std::int64_t seen = 0;
  std::int64_t assigned = 0;
};

constexpr std::int64_t kConversationTimeBits = 72057594037927935LL;
constexpr std::uint64_t kCommitBatchSize = 1000;

bool recoverable(int type) {
  switch (type) {
    case 1:
    case 3:
    case 34:
    case 42:
    case 43:
    case 44:
    case 47:
    case 48:
    case 49:
    case 50:
    case 62:
    case 66:
    case 10000:
    case 10002:
    case 838860849:
      return true;
    default:
      return false;
  }
}

std::int64_t conversation_time(const PhoneRow& phone_row, std::int64_t create_ms) {
  if (phone_row.status == 1 && phone_row.type != 62 && phone_row.type != 889192497 &&
      phone_row.type != 922746929) {
    return (std::numeric_limits<std::int64_t>::max)();
  }
  return create_ms;
}

std::int64_t assign_time(AssignClock& clock, std::uint64_t create_ms) {
  require(create_ms <= static_cast<std::uint64_t>((std::numeric_limits<std::int64_t>::max)()),
          "message timestamp out of range");
  const auto incoming = static_cast<std::int64_t>(create_ms);
  if (!clock.seen_any || incoming != clock.seen) {
    clock.seen_any = true;
    clock.seen = incoming;
    clock.assigned = incoming;
    return incoming;
  }
  require(clock.assigned < (std::numeric_limits<std::int64_t>::max)(), "cannot advance message timestamp");
  clock.assigned += 1;
  return clock.assigned;
}

bool message_table(const std::string& name) {
  return name == "message" || name == "bottlemessage" || name == "qmessage" || name == "tmessage" ||
         name == "appbrandmessage" || name == "appbrandnotifymessage" || name == "findermessage006" ||
         name == "gamelifemessage" || name == "textstatusmessage" || name == "bizfansmessage" || name == "picfansmsg";
}

bool image_table(const std::string& name) {
  return name == "ImgInfo2" || name == "finder_img_info_table" || name == "gamelife_img_info_table" ||
         name == "bizfans_img_info_table" || name == "w1w_img_info_table" || name == "biz_photo_fans_img_info_table";
}

bool video_table(const std::string& name) {
  return name == "videoinfo2" || name == "bizfansvideoinfo" || name == "textstatusvideoinfo" ||
         name == "gamelifevideoinfo" || name == "findervideoinfo" || name == "zhugemsgvideoinfo" ||
         name == "bizphotofansvideoinfo";
}

void bind_optional_text(SQLite::Statement& statement, int index, const std::optional<std::string>& value) {
  if (value) statement.bind(index, *value);
  else statement.bind(index);
}

void bind_optional_i64(SQLite::Statement& statement, int index, const std::optional<std::int64_t>& value) {
  if (value) statement.bind(index, static_cast<long long>(*value));
  else statement.bind(index);
}

void bind_optional_blob(SQLite::Statement& statement, int index,
                        const std::optional<std::vector<std::uint8_t>>& value) {
  if (!value) {
    statement.bind(index);
    return;
  }
  require(value->size() <= static_cast<std::size_t>((std::numeric_limits<int>::max)()), "blob exceeds SQLite limit");
  statement.bind(index, value->empty() ? static_cast<const void*>("") : static_cast<const void*>(value->data()),
                 static_cast<int>(value->size()));
}

void run_statement(SQLite::Statement& statement) {
  try {
    statement.exec();
    statement.reset();
  } catch (const SQLite::Exception& error) {
    throw std::runtime_error(std::string("phone store write failed: ") + error.what());
  }
}

void copy_file_with_skip(const boost::filesystem::path& source, const boost::filesystem::path& destination,
                         std::uint64_t skip_bytes) {
  const auto opened_src = host_open_path(source);
  const auto opened_dst = host_open_path(destination);
  if (skip_bytes == 0) {
    boost::filesystem::copy_file(opened_src, opened_dst);
    return;
  }
  boost::nowide::ifstream input(opened_src, std::ios::binary);
  require(static_cast<bool>(input), "failed to read attachment");
  input.seekg(static_cast<std::streamoff>(skip_bytes));
  require(static_cast<bool>(input), "failed to seek attachment");
  boost::nowide::ofstream output(opened_dst, std::ios::binary);
  require(static_cast<bool>(output), "failed to create file: " + path_text(destination));
  std::vector<std::uint8_t> buffer(1 << 20);
  while (input.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(buffer.size())) ||
         input.gcount() > 0) {
    output.write(reinterpret_cast<const char*>(buffer.data()), input.gcount());
    require(static_cast<bool>(output), "failed to write file");
  }
  require(input.eof(), "failed to read file");
}

}  // namespace

struct PhoneStore::Impl {
  boost::filesystem::path output_dir;
  boost::filesystem::path partial;
  std::string self;
  std::unique_ptr<SQLite::Database> db;
  std::unique_ptr<SQLite::Transaction> transaction;
  std::map<std::string, std::unique_ptr<SQLite::Statement>> message_stmts;
  std::map<std::string, std::unique_ptr<SQLite::Statement>> image_stmts;
  std::map<std::string, std::unique_ptr<SQLite::Statement>> video_stmts;
  std::unique_ptr<SQLite::Statement> app_stmt;
  std::unique_ptr<SQLite::Statement> contact_stmt;
  std::unique_ptr<SQLite::Statement> conversation_stmt;
  std::unique_ptr<SQLite::Statement> bottle_stmt;
  std::unique_ptr<SQLite::Statement> notice_stmt;
  std::unique_ptr<SQLite::Statement> emoji_stmt;
  bool committed = false;
  bool wrote_file = false;
  std::uint64_t next_message = 1;
  StoreStats stats;
  std::map<std::string, std::string> contacts;
  std::map<std::string, ConversationRow> conversations;
  std::map<std::string, AssignClock> clocks;
  std::set<std::pair<std::string, std::uint64_t>> seen_svr;
  NameClock name_clock;

  explicit Impl(boost::filesystem::path directory, std::string self_username, bool check_empty)
      : output_dir(std::move(directory)), self(std::move(self_username)) {
    require(!self.empty(), "missing self username");
    if (check_empty) ensure_empty_output(output_dir);
    boost::filesystem::create_directories(host_open_path(output_dir));
    partial = output_dir / "phone_store.db.partial";
    try {
      db = std::make_unique<SQLite::Database>(path_text(host_open_path(partial)),
                                              SQLite::OPEN_READWRITE | SQLite::OPEN_CREATE);
      db->exec("PRAGMA journal_mode=DELETE");
      db->exec("PRAGMA synchronous=NORMAL");
      db->exec("PRAGMA temp_store=MEMORY");
      db->exec("PRAGMA cache_size=-65536");
      db->exec(phone_schema_sql());
    } catch (const SQLite::Exception& error) {
      throw std::runtime_error(std::string("failed to create phone database: ") + error.what());
    }
    transaction = std::make_unique<SQLite::Transaction>(*db);
  }

  void rotate_transaction() {
    try {
      transaction->commit();
      transaction = std::make_unique<SQLite::Transaction>(*db);
    } catch (const SQLite::Exception& error) {
      throw std::runtime_error(std::string("failed to commit phone database: ") + error.what());
    }
  }

  ~Impl() {
    close_db();
    if (!committed && !partial.empty()) {
      boost::system::error_code error;
      boost::filesystem::remove(host_open_path(partial), error);
    }
    if (!committed && wrote_file) {
      SPDLOG_ERROR("partial attachment files may remain in output directory; remove the directory before retrying");
    }
  }

  void close_db() {
    message_stmts.clear();
    image_stmts.clear();
    video_stmts.clear();
    app_stmt.reset();
    contact_stmt.reset();
    conversation_stmt.reset();
    bottle_stmt.reset();
    notice_stmt.reset();
    emoji_stmt.reset();
    transaction.reset();
    db.reset();
  }

  std::unique_ptr<SQLite::Statement> prepare(const std::string& sql) const {
    try {
      return std::make_unique<SQLite::Statement>(*db, sql);
    } catch (const SQLite::Exception& error) {
      throw std::runtime_error(std::string("failed to prepare phone statement: ") + error.what());
    }
  }

  SQLite::Statement& message_statement(const std::string& table, bool has_seq_and_flag) {
    require(message_table(table), "unsupported message table");
    auto& slot = message_stmts[table];
    if (!slot) {
      const char* tail = has_seq_and_flag ? ", msgSeq, flag) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
                                          : ") VALUES (?,?,?,?,?,?,?,?,?,?,?,?)";
      slot = prepare(std::string("INSERT INTO ") + table +
                     " (msgId, msgSvrId, type, status, isSend, isShowTimer, createTime, talker, content, imgPath, "
                     "reserved, lvbuffer" +
                     tail);
    }
    return *slot;
  }

  SQLite::Statement& image_statement(const std::string& table) {
    require(image_table(table), "unsupported image table");
    auto& slot = image_stmts[table];
    if (!slot) {
      slot = prepare(std::string("INSERT INTO ") + table +
                     R"sql( (msgSvrId, "offset", totalLen, bigImgPath, thumbImgPath, createtime, reserved1, reserved3, compressType, msgTalker)
                            VALUES (?,?,?,?,?,?,?,?,?,?))sql");
    }
    return *slot;
  }

  SQLite::Statement& video_statement(const std::string& table) {
    require(video_table(table), "unsupported video table");
    auto& slot = video_stmts[table];
    if (!slot) {
      slot = prepare(
          std::string("INSERT INTO ") + table +
          " (filename, clientid, msgsvrid, netoffset, filenowsize, totallen, thumbnetoffset, thumblen, status, "
          "createtime, lastmodifytime, downloadtime, videolength, msglocalid, nettimes, cameratype, user, human, "
          "reserved1, reserved2, reserved3, reserved4, videofuncflag, masssendid, masssendlist, videomd5, streamvideo, "
          "statextstr, downloadscene, mmsightextinfo, preloadsize, videoformat, forward_msg_local_id, origin_file_name, "
          "msg_talker, forward_msg_talker) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,"
          "?,?,?)");
    }
    return *slot;
  }

  void insert_message(const PhoneRow& out, const BackupMessage& message, std::int64_t create_ms,
                      std::int64_t message_id) {
    require(message.svr_id <= static_cast<std::uint64_t>((std::numeric_limits<std::int64_t>::max)()),
            "message svr_id out of range");
    require(message.seq <= static_cast<std::uint64_t>((std::numeric_limits<std::int64_t>::max)()),
            "message seq out of range");
    auto& statement = message_statement(out.table, out.has_seq_and_flag);
    statement.bind(1, static_cast<long long>(message_id));
    statement.bind(2, static_cast<long long>(message.svr_id));
    statement.bind(3, out.type);
    statement.bind(4, out.status);
    statement.bind(5, out.is_send);
    statement.bind(6, 0);
    statement.bind(7, static_cast<long long>(create_ms));
    statement.bind(8, out.talker);
    statement.bind(9, out.content);
    bind_optional_text(statement, 10, out.img_path);
    bind_optional_text(statement, 11, out.reserved);
    bind_optional_blob(statement, 12, out.lvbuffer);
    if (out.has_seq_and_flag) {
      statement.bind(13, static_cast<long long>(message.seq));
      statement.bind(14, message.flag);
    }
    run_statement(statement);
  }

  void insert_images(const PhoneRow& out) {
    long long previous = 0;
    for (const auto& image : out.images) {
      auto& statement = image_statement(out.image_table);
      bind_optional_i64(statement, 1, image.msg_svr_id);
      bind_optional_i64(statement, 2, image.offset);
      bind_optional_i64(statement, 3, image.total_len);
      statement.bind(4, image.big_path);
      statement.bind(5, image.thumb_path);
      statement.bind(6, static_cast<long long>(image.create_sec));
      if (image.reserved1_from_previous && previous > 0) statement.bind(7, previous);
      else statement.bind(7);
      bind_optional_text(statement, 8, image.reserved3);
      statement.bind(9, image.compress_type);
      statement.bind(10, image.talker);
      run_statement(statement);
      previous = db->getLastInsertRowid();
    }
  }

  void insert_videos(const PhoneRow& out, std::int64_t message_id) {
    static const char kEmpty = 0;
    for (const auto& video : out.videos) {
      auto& statement = video_statement(out.video_table);
      statement.bind(1, video.filename);
      statement.bind(2, video.clientid);
      statement.bind(3, static_cast<long long>(video.msg_svr_id));
      statement.bind(4, video.net_offset);
      statement.bind(5, video.file_now_size);
      statement.bind(6, video.total_len);
      statement.bind(7, video.thumb_net_offset);
      statement.bind(8, video.thumb_len);
      statement.bind(9, video.status);
      statement.bind(10, static_cast<long long>(video.create_ms));
      statement.bind(11, static_cast<long long>(video.modify_sec));
      statement.bind(12, static_cast<long long>(video.download_time));
      statement.bind(13, video.video_length);
      statement.bind(14, static_cast<long long>(video.use_message_id ? message_id : video.msg_local_id));
      statement.bind(15, video.net_times);
      statement.bind(16, video.camera_type);
      statement.bind(17, video.user);
      statement.bind(18, video.human);
      statement.bind(19, video.reserved1);
      statement.bind(20, video.reserved2);
      statement.bind(21, video.reserved3);
      statement.bind(22, video.reserved4);
      statement.bind(23, video.video_func_flag);
      statement.bind(24, static_cast<long long>(video.mass_send_id));
      statement.bind(25, video.mass_send_list);
      statement.bind(26, video.video_md5);
      statement.bind(27, static_cast<const void*>(&kEmpty), 0);
      statement.bind(28, video.statext);
      statement.bind(29, video.download_scene);
      statement.bind(30, static_cast<const void*>(&kEmpty), 0);
      statement.bind(31, video.preload_size);
      statement.bind(32, video.video_format);
      statement.bind(33, static_cast<long long>(video.forward_local_id));
      bind_optional_text(statement, 34, video.origin_file_name);
      statement.bind(35, video.msg_talker);
      statement.bind(36, video.forward_talker);
      run_statement(statement);
    }
  }

  void insert_app(const AppRow& app, std::int64_t message_id) {
    if (!app_stmt) {
      app_stmt = prepare(
          R"sql(INSERT INTO appattach (
                  appId, sdkVer, mediaSvrId, mediaId, clientAppDataId, type, totalLen, "offset", status, isUpload,
                  createTime, lastModifyTime, fileFullPath, fullXml, msgInfoId, netTimes, isUseCdn, signature,
                  fakeAeskey, fakeSignature, msgInfoTalker
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?))sql");
    }
    auto& statement = *app_stmt;
    bind_optional_text(statement, 1, app.app_id);
    statement.bind(2, app.sdk_ver);
    bind_optional_text(statement, 3, app.media_svr_id);
    statement.bind(4);
    statement.bind(5);
    statement.bind(6, app.type);
    statement.bind(7, static_cast<long long>(app.total_len));
    statement.bind(8, static_cast<long long>(app.offset));
    statement.bind(9, app.status);
    statement.bind(10, app.is_upload);
    statement.bind(11, static_cast<long long>(app.create_time));
    statement.bind(12, static_cast<long long>(app.last_modify));
    statement.bind(13, app.file_full_path);
    statement.bind(14);
    statement.bind(15, static_cast<long long>(message_id));
    statement.bind(16, static_cast<long long>(app.net_times));
    statement.bind(17, app.is_use_cdn);
    statement.bind(18);
    statement.bind(19);
    statement.bind(20);
    statement.bind(21, app.talker);
    run_statement(statement);
  }

  void insert_emoji(const EmojiRow& emoji) {
    if (!emoji_stmt) {
      emoji_stmt = prepare(
          R"sql(INSERT OR IGNORE INTO EmojiInfo (
                  md5, svrid, catalog, type, size, start, state, name, content, reserved1, reserved2, reserved3,
                  reserved4, app_id, groupId, lastUseTime, framesInfo, idx, temp, source, needupload, designerID,
                  thumbUrl, cdnUrl, encrypturl, aeskey, width, height, externUrl, externMd5, activityid, tpurl,
                  tpauthkey, wxamMd5, attachedText, captureStatus, attachedEmojiMD5, imitateMd5, captureUploadErrCode,
                  captureUploadCounter, captureEnterTime, lensId, attachTextColor, captureScene, attr, linkId,
                  meanings, isOcrProcessed, custom_meaning, emojiFlag, storeUnique
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?))sql");
    }
    auto& statement = *emoji_stmt;
    static const char kEmpty = 0;
    statement.bind(1, emoji.md5);
    statement.bind(2, emoji.svrid);
    statement.bind(3, 65);
    statement.bind(4, emoji.type);
    statement.bind(5, emoji.size);
    statement.bind(6, 0);
    statement.bind(7, 0);
    statement.bind(8, "");
    statement.bind(9, "");
    statement.bind(10, "");
    statement.bind(11, "");
    statement.bind(12, 0);
    statement.bind(13, 0);
    statement.bind(14, "");
    statement.bind(15, emoji.group_id);
    statement.bind(16, static_cast<long long>(0));
    statement.bind(17, "");
    statement.bind(18, 0);
    statement.bind(19, 0);
    statement.bind(20, 0);
    statement.bind(21, 0);
    statement.bind(22, emoji.designer_id);
    statement.bind(23, emoji.thumb_url);
    bind_optional_text(statement, 24, emoji.cdn_url);
    bind_optional_text(statement, 25, emoji.encrypt_url);
    bind_optional_text(statement, 26, emoji.aeskey);
    statement.bind(27, emoji.width);
    statement.bind(28, emoji.height);
    bind_optional_text(statement, 29, emoji.extern_url);
    bind_optional_text(statement, 30, emoji.extern_md5);
    statement.bind(31, emoji.activity_id);
    statement.bind(32, emoji.tpurl);
    statement.bind(33, emoji.tpauthkey);
    statement.bind(34);
    statement.bind(35, emoji.attached_text);
    statement.bind(36, 0);
    statement.bind(37, static_cast<const void*>(&kEmpty), 0);
    statement.bind(38, "");
    statement.bind(39, 0);
    statement.bind(40, 0);
    statement.bind(41, static_cast<long long>(0));
    statement.bind(42, emoji.lens_id);
    statement.bind(43, emoji.attach_text_color);
    statement.bind(44, 0);
    statement.bind(45);
    statement.bind(46, emoji.link_id);
    statement.bind(47);
    statement.bind(48, 0);
    statement.bind(49);
    statement.bind(50, static_cast<long long>(0));
    statement.bind(51, emoji.store_unique);
    run_statement(statement);
  }

  void insert_notice(const PhoneRow& out, std::int64_t message_id) {
    if (out.notice_rows.empty()) return;
    if (!notice_stmt) {
      notice_stmt = prepare(
          "INSERT INTO ChatroomNoticeAttachIndex (msgId, dataId, dataPath, thumbPath, size) VALUES (?,?,?,?,?)");
    }
    for (const auto& row : out.notice_rows) {
      auto& statement = *notice_stmt;
      statement.bind(1, static_cast<long long>(message_id));
      statement.bind(2, row.data_id);
      statement.bind(3, row.data_path);
      statement.bind(4, row.thumb_path);
      statement.bind(5, static_cast<long long>(row.size));
      run_statement(statement);
    }
  }

  SQLite::Statement& conversation_statement(bool bottle) {
    auto& slot = bottle ? bottle_stmt : conversation_stmt;
    if (!slot) {
      const char* table = bottle ? "rbottleconversation" : "rconversation";
      slot = prepare(std::string("INSERT INTO ") + table +
                     " (username, msgCount, unReadCount, status, isSend, conversationTime, content, msgType, flag) "
                     "VALUES (?,?,?,?,?,?,?,?,?)");
    }
    return *slot;
  }
};

PhoneStore::PhoneStore(boost::filesystem::path output_dir, std::string self_username, bool check_empty)
    : impl_(std::make_unique<Impl>(std::move(output_dir), std::move(self_username), check_empty)) {}

PhoneStore::~PhoneStore() = default;

void PhoneStore::add_contact(std::string username, std::string nickname) {
  if (username.empty()) return;
  auto& slot = impl_->contacts[username];
  if (!nickname.empty()) slot = std::move(nickname);
}

bool PhoneStore::add_message(const BackupMessage& message, bool allow_move) {
  if (!recoverable(message.type)) {
    ++impl_->stats.dropped_type;
    return false;
  }
  if (message.from.empty() || message.to.empty()) {
    ++impl_->stats.dropped_empty;
    return false;
  }
  if (message.svr_id == 0 && message.type != 49) {
    ++impl_->stats.dropped_svr;
    return false;
  }

  const auto talker = resolve_conversation_key(message.from, message.to, impl_->self);
  require(!talker.empty(), "cannot place message into conversation");
  if (message.svr_id != 0 &&
      impl_->seen_svr.find(std::make_pair(talker, message.svr_id)) != impl_->seen_svr.end()) {
    return false;
  }
  const auto create_ms = assign_time(impl_->clocks[talker], message.create_ms);
  require(impl_->next_message <= static_cast<std::uint64_t>((std::numeric_limits<std::int64_t>::max)()),
          "message id out of range");
  const auto message_id = static_cast<std::int64_t>(impl_->next_message);
  const auto phone_row = build_phone_row(message, impl_->self, talker, create_ms, message_id, impl_->name_clock,
                                         [&](const std::string& relative) {
                                           return boost::filesystem::exists(
                                               host_open_path(impl_->output_dir / utf8_path(relative)));
                                         });
  if (!phone_row) {
    SPDLOG_WARN("phone row builder rejected message (type={}, svr_id={})", message.type, message.svr_id);
    return false;
  }

  for (std::size_t file_index = 0; file_index < phone_row->files.size(); ++file_index) {
    const auto& file = phone_row->files[file_index];
    const auto relative = utf8_path(file.relative);
    require(!relative.empty() && !relative.is_absolute(), "attachment path conflict");
    const auto full = impl_->output_dir / relative;
    const auto opened_full = host_open_path(full);
    if (!file.copy_from_relative.empty()) {
      const auto copy_from_rel = utf8_path(file.copy_from_relative);
      require(!copy_from_rel.empty() && !copy_from_rel.is_absolute() && copy_from_rel != relative,
              "attachment path conflict: " + file.relative);
      const auto existing = impl_->output_dir / copy_from_rel;
      const auto opened_existing = host_open_path(existing);
      require(boost::filesystem::is_regular_file(opened_existing) && !boost::filesystem::exists(opened_full),
              "attachment path conflict: " + file.relative);
      boost::filesystem::create_directories(opened_full.parent_path());
      boost::filesystem::copy_file(opened_existing, opened_full);
    } else if (!file.source_file_path.empty()) {
      const auto source = utf8_path(file.source_file_path);
      require(boost::filesystem::is_regular_file(host_open_path(source)),
              "attachment file missing: " + file.relative);
      if (file.replace && boost::filesystem::exists(opened_full)) boost::filesystem::remove(opened_full);
      require(file.replace || !boost::filesystem::exists(opened_full), "attachment path conflict: " + file.relative);
      boost::filesystem::create_directories(opened_full.parent_path());
      bool shared_later = false;
      for (std::size_t next = file_index + 1; next < phone_row->files.size(); ++next) {
        if (phone_row->files[next].source_file_path == file.source_file_path) {
          shared_later = true;
          break;
        }
      }
      if (allow_move && file.skip_bytes == 0 && !shared_later) {
        boost::filesystem::rename(host_open_path(source), opened_full);
      } else {
        copy_file_with_skip(source, full, file.skip_bytes);
      }
    } else {
      require(file.replace || !boost::filesystem::exists(opened_full), "attachment path conflict: " + file.relative);
      write_file(full, file.bytes.data(), file.bytes.size());
    }
    impl_->wrote_file = true;
  }

  ++impl_->next_message;
  impl_->insert_message(*phone_row, message, create_ms, message_id);
  impl_->insert_images(*phone_row);
  impl_->insert_videos(*phone_row, message_id);
  if (phone_row->app && is_stored_app_type(phone_row->type)) impl_->insert_app(*phone_row->app, message_id);
  impl_->insert_notice(*phone_row, message_id);
  if (phone_row->emoji) impl_->insert_emoji(*phone_row->emoji);

  if (phone_row->conversation_eligible) {
    auto& conversation = impl_->conversations[talker];
    conversation.bottle = phone_row->bottle;
    conversation.unread += phone_row->unread_add;
    if (!conversation.have || create_ms >= conversation.create_ms) {
      conversation.have = true;
      conversation.create_ms = create_ms;
      conversation.conversation_time = conversation_time(*phone_row, create_ms);
      conversation.type = phone_row->type;
      conversation.status = phone_row->status;
      conversation.is_send = phone_row->is_send;
      conversation.content = phone_row->content;
    }
  }
  impl_->contacts.emplace(message.from, "");
  impl_->contacts.emplace(message.to, "");
  impl_->contacts.emplace(talker, "");

  switch (phone_row->kind) {
    case PhoneRowKind::Image:
      ++impl_->stats.images;
      break;
    case PhoneRowKind::Voice:
      ++impl_->stats.voices;
      break;
    case PhoneRowKind::Video:
      ++impl_->stats.videos;
      break;
    case PhoneRowKind::File:
      ++impl_->stats.files;
      break;
    case PhoneRowKind::Emoji:
      ++impl_->stats.emoji;
      break;
    case PhoneRowKind::Plain:
      break;
  }
  if (phone_row->missing_media) ++impl_->stats.missing_media;
  ++impl_->stats.written;
  if (message.svr_id != 0) impl_->seen_svr.emplace(talker, message.svr_id);
  if (impl_->stats.written % kCommitBatchSize == 0) {
    impl_->rotate_transaction();
    SPDLOG_INFO("written {} messages", impl_->stats.written);
  }
  return true;
}

void PhoneStore::commit() {
  require(impl_->db != nullptr && !impl_->committed, "phone database already closed");
  if (!impl_->contact_stmt) {
    impl_->contact_stmt = impl_->prepare("INSERT INTO rcontact (username, nickname, type) VALUES (?,?,0)");
  }
  for (const auto& contact : impl_->contacts) {
    auto& statement = *impl_->contact_stmt;
    statement.bind(1, contact.first);
    statement.bind(2, contact.second);
    run_statement(statement);
  }
  for (const auto& item : impl_->conversations) {
    if (!item.second.have) continue;
    auto& statement = impl_->conversation_statement(item.second.bottle);
    statement.bind(1, item.first);
    statement.bind(2, 0);
    statement.bind(3, item.second.unread);
    statement.bind(4, item.second.status);
    statement.bind(5, item.second.is_send);
    statement.bind(6, static_cast<long long>(item.second.conversation_time));
    statement.bind(7, item.second.content);
    statement.bind(8, std::to_string(item.second.type));
    statement.bind(9, static_cast<long long>(item.second.create_ms & kConversationTimeBits));
    run_statement(statement);
  }
  try {
    impl_->transaction->commit();
  } catch (const SQLite::Exception& error) {
    throw std::runtime_error(std::string("failed to commit phone database: ") + error.what());
  }
  impl_->close_db();
  boost::filesystem::rename(host_open_path(impl_->partial), host_open_path(impl_->output_dir / "phone_store.db"));
  impl_->committed = true;
  const auto& stats = impl_->stats;
  const auto dropped = stats.dropped_empty + stats.dropped_svr + stats.dropped_type;
  SPDLOG_INFO("done: {} messages, images {}, voices {}, videos {}, files {}, emoji {}, skipped {}, missing media {}",
              stats.written, stats.images, stats.voices, stats.videos, stats.files, stats.emoji, dropped,
              stats.missing_media);
}

const StoreStats& PhoneStore::stats() const { return impl_->stats; }
