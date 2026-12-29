// Not part of Core. Judges settings.json documents with Core's own UniValue as ReadSettings
// (util/settings.cpp) does. Built and run by univalue-capture.py. One document a line on stdin and
// one verdict a line on stdout; bytes outside '!'..'~' and '%' itself are written %XX, and so is ')'
// in a verdict's strings.
#include <univalue.h>

#include <cstdio>
#include <iostream>
#include <set>
#include <string>

static std::string Escape(const std::string& bytes)
{
    std::string out;
    for (unsigned char c : bytes) {
        char buf[4];
        std::snprintf(buf, sizeof buf, c > 0x20 && c < 0x7f && c != '%' && c != ')' ? "%c" : "%%%02X", c);
        out += buf;
    }
    return out;
}

static std::string Unescape(const std::string& text)
{
    std::string out;
    for (size_t i = 0; i < text.size(); ++i) {
        if (text[i] == '%') {
            out += static_cast<char>(std::stoi(text.substr(i + 1, 2), nullptr, 16));
            i += 2;
        } else {
            out += text[i];
        }
    }
    return out;
}

template <typename Int>
static std::string GetInt(const UniValue& v)
{
    try {
        return std::to_string(v.getInt<Int>());
    } catch (const std::exception&) {
        return "-";
    }
}

static void Dump(const UniValue& v, std::string& out)
{
    switch (v.getType()) {
    case UniValue::VNULL: out += "null"; break;
    case UniValue::VBOOL: out += v.isTrue() ? "true" : "false"; break;
    case UniValue::VNUM: out += "num(" + v.getValStr() + "," + GetInt<int>(v) + "," + GetInt<int64_t>(v) + ")"; break;
    case UniValue::VSTR: out += "str(" + Escape(v.getValStr()) + ")"; break;
    case UniValue::VARR:
        out += "[";
        for (const UniValue& item : v.getValues()) { Dump(item, out); out += ";"; }
        out += "]";
        break;
    case UniValue::VOBJ:
        out += "{";
        for (size_t i = 0; i < v.size(); ++i) {
            out += "str(" + Escape(v.getKeys()[i]) + ")=";
            Dump(v.getValues()[i], out);
            out += ";";
        }
        out += "}";
        break;
    }
}

static std::string Judge(const std::string& file)
{
    if (file.empty()) return "empty";
    UniValue in;
    if (!in.read(file) || !in.isObject()) return "refused";
    std::set<std::string> keys;
    for (const std::string& key : in.getKeys()) {
        if (!keys.insert(key).second) return "refused";
    }
    std::string out;
    Dump(in, out);
    return out;
}

int main()
{
    for (std::string line; std::getline(std::cin, line);) std::cout << Judge(Unescape(line)) << "\n";
}
