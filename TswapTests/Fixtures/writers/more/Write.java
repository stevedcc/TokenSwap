// See ../more.py. Prints [[writer, value name, text], ...].
import com.fasterxml.jackson.core.json.JsonWriteFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;
import com.fasterxml.jackson.dataformat.yaml.YAMLGenerator;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import java.io.File;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.yaml.snakeyaml.DumperOptions;
import org.yaml.snakeyaml.Yaml;

public final class Write {
    public static void main(String[] args) throws Exception {
        ObjectMapper json = new ObjectMapper();
        ObjectMapper ascii = JsonMapper.builder().enable(JsonWriteFeature.ESCAPE_NON_ASCII).build();
        ObjectMapper yaml = new ObjectMapper(new YAMLFactory());
        ObjectMapper minimal = new ObjectMapper(new YAMLFactory().enable(YAMLGenerator.Feature.MINIMIZE_QUOTES));
        Gson gson = new Gson(), plain = new GsonBuilder().disableHtmlEscaping().setPrettyPrinting().create();
        DumperOptions block = new DumperOptions(), escaped = new DumperOptions();
        block.setDefaultFlowStyle(DumperOptions.FlowStyle.BLOCK);
        escaped.setAllowUnicode(false);

        List<List<String>> outputs = new ArrayList<>();
        Map<?, ?> values = json.readValue(new File(args[0]), LinkedHashMap.class);
        for (Map.Entry<?, ?> entry : values.entrySet()) {
            Map<String, Object> item = new LinkedHashMap<>(), k = new LinkedHashMap<>(), document = new LinkedHashMap<>();
            item.put("p", entry.getValue());
            item.put("q", 2);
            k.put("in", List.of(item));
            document.put("a", 1);
            document.put("k", k);
            document.put("z", 3);
            Map<String, String> texts = new LinkedHashMap<>();
            texts.put("jackson", json.writeValueAsString(document));
            texts.put("jackson, pretty", json.writerWithDefaultPrettyPrinter().writeValueAsString(document));
            texts.put("jackson, ascii", ascii.writeValueAsString(document));
            texts.put("jackson twice", json.writeValueAsString(json.writeValueAsString(document)));
            texts.put("jackson yaml", yaml.writeValueAsString(document));
            texts.put("jackson yaml, few quotes", minimal.writeValueAsString(document));
            texts.put("gson", gson.toJson(document));
            texts.put("gson, no HTML escapes, pretty", plain.toJson(document));
            texts.put("snakeyaml", new Yaml().dump(document));
            texts.put("snakeyaml, block", new Yaml(block).dump(document));
            texts.put("snakeyaml, ascii", new Yaml(escaped).dump(document));
            texts.forEach((writer, text) -> outputs.add(List.of(writer, (String) entry.getKey(), text)));
        }
        System.out.print(ascii.writeValueAsString(outputs));
    }
}
