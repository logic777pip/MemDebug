#pragma once

#include <string>
#include <vector>
#include <cstdint>
#include <cctype>
#include <stdexcept>
#include <sstream>
#include <cstdio>
#include <map>

namespace jsonutil {

inline std::string Escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
        case '\"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\b': out += "\\b"; break;
        case '\f': out += "\\f"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) {
                char buf[8];
                std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                out += buf;
            } else {
                out.push_back(static_cast<char>(c));
            }
        }
    }
    return out;
}

inline std::string Quote(const std::string& s) {
    return "\"" + Escape(s) + "\"";
}

// Minimal JSON value for response parsing.
enum class Type { Null, Bool, Number, String, Array, Object };

struct Value {
    Type type = Type::Null;
    bool b = false;
    double n = 0;
    std::string s;
    std::vector<Value> a;
    std::map<std::string, Value> o;

    bool IsNull() const { return type == Type::Null; }
    bool IsString() const { return type == Type::String; }
    bool IsObject() const { return type == Type::Object; }
    bool IsArray() const { return type == Type::Array; }
    bool IsNumber() const { return type == Type::Number; }
    bool IsBool() const { return type == Type::Bool; }

    const Value& operator[](const std::string& key) const {
        static Value nullv;
        auto it = o.find(key);
        return it == o.end() ? nullv : it->second;
    }
    const Value& operator[](size_t idx) const {
        static Value nullv;
        return idx < a.size() ? a[idx] : nullv;
    }
    std::string asString() const {
        if (type == Type::String) return s;
        if (type == Type::Number) {
            std::ostringstream oss;
            oss << n;
            return oss.str();
        }
        if (type == Type::Bool) return b ? "true" : "false";
        return {};
    }
    double asNumber(double def = 0) const { return type == Type::Number ? n : def; }
    bool asBool(bool def = false) const { return type == Type::Bool ? b : def; }
    size_t size() const {
        if (type == Type::Array) return a.size();
        if (type == Type::Object) return o.size();
        return 0;
    }
};

class Parser {
public:
    explicit Parser(const std::string& text) : t_(text) {}

    Value Parse() {
        Skip();
        Value v = ParseValue();
        return v;
    }

private:
    const std::string& t_;
    size_t i_ = 0;

    void Skip() {
        while (i_ < t_.size() && std::isspace(static_cast<unsigned char>(t_[i_]))) ++i_;
    }

    char Peek() const { return i_ < t_.size() ? t_[i_] : '\0'; }
    char Get() { return i_ < t_.size() ? t_[i_++] : '\0'; }

    Value ParseValue() {
        Skip();
        char c = Peek();
        if (c == '{') return ParseObject();
        if (c == '[') return ParseArray();
        if (c == '"') return ParseString();
        if (c == 't' || c == 'f') return ParseBool();
        if (c == 'n') return ParseNull();
        return ParseNumber();
    }

    Value ParseObject() {
        Value v;
        v.type = Type::Object;
        Get(); // {
        Skip();
        if (Peek() == '}') { Get(); return v; }
        while (true) {
            Skip();
            if (Peek() != '"') throw std::runtime_error("json object key");
            Value key = ParseString();
            Skip();
            if (Get() != ':') throw std::runtime_error("json colon");
            Value val = ParseValue();
            v.o.emplace(key.s, std::move(val));
            Skip();
            char c = Get();
            if (c == '}') break;
            if (c != ',') throw std::runtime_error("json object comma");
        }
        return v;
    }

    Value ParseArray() {
        Value v;
        v.type = Type::Array;
        Get(); // [
        Skip();
        if (Peek() == ']') { Get(); return v; }
        while (true) {
            v.a.push_back(ParseValue());
            Skip();
            char c = Get();
            if (c == ']') break;
            if (c != ',') throw std::runtime_error("json array comma");
        }
        return v;
    }

    Value ParseString() {
        Value v;
        v.type = Type::String;
        Get(); // "
        while (i_ < t_.size()) {
            char c = Get();
            if (c == '"') break;
            if (c == '\\') {
                char e = Get();
                switch (e) {
                case '"': v.s.push_back('"'); break;
                case '\\': v.s.push_back('\\'); break;
                case '/': v.s.push_back('/'); break;
                case 'b': v.s.push_back('\b'); break;
                case 'f': v.s.push_back('\f'); break;
                case 'n': v.s.push_back('\n'); break;
                case 'r': v.s.push_back('\r'); break;
                case 't': v.s.push_back('\t'); break;
                case 'u': {
                    unsigned code = 0;
                    for (int k = 0; k < 4; ++k) {
                        char h = Get();
                        code <<= 4;
                        if (h >= '0' && h <= '9') code |= (h - '0');
                        else if (h >= 'a' && h <= 'f') code |= (h - 'a' + 10);
                        else if (h >= 'A' && h <= 'F') code |= (h - 'A' + 10);
                    }
                    if (code < 0x80) v.s.push_back(static_cast<char>(code));
                    else if (code < 0x800) {
                        v.s.push_back(static_cast<char>(0xC0 | (code >> 6)));
                        v.s.push_back(static_cast<char>(0x80 | (code & 0x3F)));
                    } else {
                        v.s.push_back(static_cast<char>(0xE0 | (code >> 12)));
                        v.s.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
                        v.s.push_back(static_cast<char>(0x80 | (code & 0x3F)));
                    }
                    break;
                }
                default: v.s.push_back(e); break;
                }
            } else {
                v.s.push_back(c);
            }
        }
        return v;
    }

    Value ParseNumber() {
        Value v;
        v.type = Type::Number;
        size_t start = i_;
        if (Peek() == '-') Get();
        while (std::isdigit(static_cast<unsigned char>(Peek()))) Get();
        if (Peek() == '.') {
            Get();
            while (std::isdigit(static_cast<unsigned char>(Peek()))) Get();
        }
        if (Peek() == 'e' || Peek() == 'E') {
            Get();
            if (Peek() == '+' || Peek() == '-') Get();
            while (std::isdigit(static_cast<unsigned char>(Peek()))) Get();
        }
        v.n = std::strtod(t_.c_str() + start, nullptr);
        return v;
    }

    Value ParseBool() {
        Value v;
        v.type = Type::Bool;
        if (t_.compare(i_, 4, "true") == 0) { i_ += 4; v.b = true; return v; }
        if (t_.compare(i_, 5, "false") == 0) { i_ += 5; v.b = false; return v; }
        throw std::runtime_error("json bool");
    }

    Value ParseNull() {
        if (t_.compare(i_, 4, "null") == 0) { i_ += 4; return {}; }
        throw std::runtime_error("json null");
    }
};

inline Value Parse(const std::string& text) {
    return Parser(text).Parse();
}

} // namespace jsonutil
