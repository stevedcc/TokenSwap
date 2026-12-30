// See ../more.py. Reads values.json with jansson; prints [[writer, value name, text], ...].
#include <cjson/cJSON.h>
#include <jansson.h>
#include <stdlib.h>
#include <string.h>

static json_t *outputs;

static void add(const char *writer, const char *name, char *text) {
    if (!text) abort();
    if (json_array_append_new(outputs, json_pack("[sss]", writer, name, text))) abort();
    free(text);
}

int main(int argc, char **argv) {
    json_error_t error;
    json_t *values = argc == 2 ? json_load_file(argv[1], 0, &error) : NULL;
    if (!values) abort();
    outputs = json_array();
    const char *name;
    json_t *value;
    json_object_foreach(values, name, value) {
        json_t *document = json_pack("{sis{s[{sOsi}]}si}", "a", 1, "k", "in", "p", value, "q", 2, "z", 3);
        if (!document) abort();
        add("jansson", name, json_dumps(document, 0));
        add("jansson, indented", name, json_dumps(document, JSON_INDENT(2)));
        add("jansson, ascii", name, json_dumps(document, JSON_ENSURE_ASCII));
        add("jansson, escaped slash", name, json_dumps(document, JSON_ESCAPE_SLASH | JSON_COMPACT));
        json_decref(document);

        cJSON *root = cJSON_CreateObject(), *k, *in, *item;
        cJSON_AddNumberToObject(root, "a", 1);
        k = cJSON_AddObjectToObject(root, "k");
        in = cJSON_AddArrayToObject(k, "in");
        cJSON_AddItemToArray(in, item = cJSON_CreateObject());
        cJSON_AddStringToObject(item, "p", json_string_value(value));
        cJSON_AddNumberToObject(item, "q", 2);
        cJSON_AddNumberToObject(root, "z", 3);
        add("cJSON", name, cJSON_Print(root));
        add("cJSON, unformatted", name, cJSON_PrintUnformatted(root));
        cJSON_Delete(root);
    }
    return json_dumpf(outputs, stdout, JSON_ENSURE_ASCII) || fflush(stdout);
}
