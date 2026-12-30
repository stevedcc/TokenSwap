// See ../more.py. Prints [[writer, value name, text], ...].
#include <fstream>
#include <iostream>
#include <nlohmann/json.hpp>
#include <rapidjson/prettywriter.h>
#include <rapidjson/stringbuffer.h>
#include <rapidjson/writer.h>
#include <yaml-cpp/yaml.h>

using nlohmann::ordered_json;

template <class Writer>
static std::string rapid(const std::string &value) {
    rapidjson::StringBuffer buffer;
    Writer w(buffer);
    w.StartObject();
    w.Key("a"); w.Int(1);
    w.Key("k"); w.StartObject(); w.Key("in"); w.StartArray();
    w.StartObject(); w.Key("p"); w.String(value.data(), static_cast<rapidjson::SizeType>(value.size())); w.Key("q"); w.Int(2); w.EndObject();
    w.EndArray(); w.EndObject();
    w.Key("z"); w.Int(3);
    w.EndObject();
    return buffer.GetString();
}

static std::string yaml(const std::string &value, YAML::EMITTER_MANIP charset, YAML::EMITTER_MANIP style) {
    YAML::Emitter e;
    e.SetOutputCharset(charset);
    e.SetStringFormat(style);
    e << YAML::BeginMap << YAML::Key << "a" << YAML::Value << 1 << YAML::Key << "k" << YAML::Value << YAML::BeginMap << YAML::Key << "in"
      << YAML::Value << YAML::BeginSeq << YAML::BeginMap << YAML::Key << "p" << YAML::Value << value << YAML::Key << "q" << YAML::Value << 2
      << YAML::EndMap << YAML::EndSeq << YAML::EndMap << YAML::Key << "z" << YAML::Value << 3 << YAML::EndMap;
    if (!e.good()) throw std::runtime_error(e.GetLastError());
    return e.c_str();
}

int main(int, char **argv) {
    std::ifstream file(argv[1]);
    const auto values = ordered_json::parse(file);
    auto outputs = ordered_json::array();
    for (const auto &[name, v] : values.items()) {
        const auto value = v.get<std::string>();
        const auto add = [&, n = name](const char *writer, const std::string &text) { outputs.push_back({writer, n, text}); };
        const ordered_json document = {{"a", 1}, {"k", {{"in", ordered_json::array({{{"p", value}, {"q", 2}}})}}}, {"z", 3}};
        add("nlohmann json", document.dump());
        add("nlohmann json, indented", document.dump(2));
        add("nlohmann json, ascii", document.dump(-1, ' ', true));
        add("nlohmann json twice", ordered_json(document.dump()).dump());
        using Buffer = rapidjson::StringBuffer;
        add("rapidjson", rapid<rapidjson::Writer<Buffer>>(value));
        add("rapidjson, pretty", rapid<rapidjson::PrettyWriter<Buffer>>(value));
        add("rapidjson, ascii", rapid<rapidjson::Writer<Buffer, rapidjson::UTF8<>, rapidjson::ASCII<>>>(value));
        add("yaml-cpp", yaml(value, YAML::EmitNonAscii, YAML::Auto));
        add("yaml-cpp, ascii", yaml(value, YAML::EscapeNonAscii, YAML::Auto));
        add("yaml-cpp, as JSON", yaml(value, YAML::EscapeAsJson, YAML::DoubleQuoted));
        add("yaml-cpp, single quotes", yaml(value, YAML::EmitNonAscii, YAML::SingleQuoted));
        add("yaml-cpp, literal", yaml(value, YAML::EmitNonAscii, YAML::Literal));
    }
    std::cout << outputs.dump(-1, ' ', true);
}
