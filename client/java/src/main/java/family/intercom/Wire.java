package family.intercom;

import com.google.gson.*;
import org.erdtman.jcs.JsonCanonicalizer;
import java.nio.ByteBuffer;
import java.nio.charset.*;
import java.util.*;

/** Strict protocol JSON. Never use Gson's output directly as signing bytes. */
public final class Wire {
    public static final int MAX_BYTES = 12 * 1024 * 1024;
    private Wire() {}
    public static String canonical(JsonElement value) {
        unicode(value);
        try { return new JsonCanonicalizer(value.toString()).getEncodedString(); }
        catch (Exception e) { throw new IllegalArgumentException("Invalid canonical JSON", e); }
    }
    public static JsonElement parse(byte[] bytes) {
        return parse(bytes,MAX_BYTES);
    }
    static JsonElement parse(byte[] bytes,int max) {
        if (bytes.length > max) throw new IllegalArgumentException("JSON size limit");
        try {
            String text = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString();
            int depth = 0; boolean quoted = false, escape = false;
            for (char c : text.toCharArray()) {
                if (quoted) { if (escape) escape=false; else if (c=='\\') escape=true; else if (c=='"') quoted=false; }
                else if (c=='"') quoted=true;
                else if (c=='{' || c=='[') { if (++depth>32) throw new IllegalArgumentException("JSON depth limit"); }
                else if (c=='}' || c==']') depth--;
            }
            // JCS rejects duplicate properties and invalid Unicode before Gson can discard them.
            unicode(JsonParser.parseString(text));
            String canonical = new JsonCanonicalizer(text).getEncodedString();
            return JsonParser.parseString(canonical);
        } catch (Exception e) { throw new IllegalArgumentException("Invalid protocol JSON", e); }
    }
    private static void unicode(JsonElement value) {
        if(value.isJsonObject())for(Map.Entry<String,JsonElement> e:value.getAsJsonObject().entrySet()){unicodeString(e.getKey());unicode(e.getValue());}
        else if(value.isJsonArray())for(JsonElement e:value.getAsJsonArray())unicode(e);
        else if(value.isJsonPrimitive() && value.getAsJsonPrimitive().isString())unicodeString(value.getAsString());
    }
    private static void unicodeString(String value) {
        for(int i=0;i<value.length();i++){
            char c=value.charAt(i);
            if(Character.isHighSurrogate(c)){if(++i>=value.length() || !Character.isLowSurrogate(value.charAt(i)))throw new IllegalArgumentException("Invalid Unicode");}
            else if(Character.isLowSurrogate(c))throw new IllegalArgumentException("Invalid Unicode");
        }
    }
    public static JsonObject object(Object... entries) {
        if (entries.length % 2 != 0) throw new IllegalArgumentException("Key/value pairs required");
        JsonObject result = new JsonObject();
        for (int i=0;i<entries.length;i+=2) result.add((String)entries[i], json(entries[i+1]));
        return result;
    }
    public static JsonElement json(Object value) {
        if (value==null) return JsonNull.INSTANCE;
        if (value instanceof JsonElement) return (JsonElement)value;
        if (value instanceof String) return new JsonPrimitive((String)value);
        if (value instanceof Boolean) return new JsonPrimitive((Boolean)value);
        if (value instanceof Number) return new JsonPrimitive((Number)value);
        throw new IllegalArgumentException("Unsupported JSON value");
    }
    public static JsonArray array(Object... values) {
        JsonArray a=new JsonArray(); for (Object v:values) a.add(json(v)); return a;
    }
    public static JsonObject without(JsonObject object,String key) { JsonObject copy=object.deepCopy();copy.remove(key);return copy; }
    public static String string(JsonObject o,String key) {
        JsonElement value=o.get(key);
        if(value==null||!value.isJsonPrimitive()||!value.getAsJsonPrimitive().isString())throw new IllegalArgumentException("Expected string: "+key);
        return value.getAsString();
    }
    public static long integer(JsonObject o,String key) {
        if(!o.has(key)||!o.get(key).isJsonPrimitive()||!o.getAsJsonPrimitive(key).isNumber())throw new IllegalArgumentException("Expected number: "+key);
        double value=o.get(key).getAsDouble();
        if (!Double.isFinite(value) || value!=Math.rint(value) || Math.abs(value)>9007199254740991d) throw new IllegalArgumentException("Invalid integer");
        return (long)value;
    }
    public static void fields(JsonObject object,String... allowed) {
        Set<String> names=new HashSet<>(Arrays.asList(allowed));
        for (String key:object.keySet()) if (!names.contains(key)) throw new IllegalArgumentException("Unknown field: "+key);
    }
    public static byte[] bytes(JsonElement value) { return canonical(value).getBytes(StandardCharsets.UTF_8); }
    public static String b64(byte[] value) { return Base64.getUrlEncoder().withoutPadding().encodeToString(value); }
    public static byte[] unb64(String value) {
        if (!value.matches("[A-Za-z0-9_-]*")) throw new IllegalArgumentException("Invalid base64url");
        byte[] bytes=Base64.getUrlDecoder().decode(value);
        if (!b64(bytes).equals(value)) throw new IllegalArgumentException("Noncanonical base64url");
        return bytes;
    }
}
