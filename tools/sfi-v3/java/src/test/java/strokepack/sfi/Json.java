package strokepack.sfi;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A tiny strict JSON reader for the conformance vectors: objects
 * (LinkedHashMap), arrays (List), strings (with \\u escapes), integers (Long),
 * true, false and null. No floats: the vectors have none.
 */
final class Json {
    private final String s;
    private int at;

    private Json(String s) {
        this.s = s;
    }

    static Object parse(String text) {
        Json p = new Json(text);
        p.ws();
        Object v = p.value();
        p.ws();
        if (p.at != p.s.length()) throw p.error("trailing data");
        return v;
    }

    private IllegalArgumentException error(String msg) {
        return new IllegalArgumentException("JSON: " + msg + " at " + at);
    }

    private void ws() {
        while (at < s.length() && " \t\r\n".indexOf(s.charAt(at)) >= 0) at++;
    }

    private char peek() {
        if (at >= s.length()) throw error("unexpected end");
        return s.charAt(at);
    }

    private void expect(char c) {
        if (peek() != c) throw error("expected '" + c + "'");
        at++;
    }

    private Object value() {
        char c = peek();
        switch (c) {
            case '{': return object();
            case '[': return array();
            case '"': return string();
            case 't': literal("true"); return Boolean.TRUE;
            case 'f': literal("false"); return Boolean.FALSE;
            case 'n': literal("null"); return null;
            default:
                if (c == '-' || (c >= '0' && c <= '9')) return integer();
                throw error("unexpected '" + c + "'");
        }
    }

    private void literal(String word) {
        if (!s.startsWith(word, at)) throw error("expected " + word);
        at += word.length();
    }

    private Map<String, Object> object() {
        expect('{');
        Map<String, Object> m = new LinkedHashMap<>();
        ws();
        if (peek() == '}') {
            at++;
            return m;
        }
        while (true) {
            ws();
            String k = string();
            ws();
            expect(':');
            ws();
            if (m.containsKey(k)) {
                throw error("duplicate key " + k);
            }
            m.put(k, value());
            ws();
            if (peek() == ',') {
                at++;
                continue;
            }
            expect('}');
            return m;
        }
    }

    private List<Object> array() {
        expect('[');
        List<Object> list = new ArrayList<>();
        ws();
        if (peek() == ']') {
            at++;
            return list;
        }
        while (true) {
            ws();
            list.add(value());
            ws();
            if (peek() == ',') {
                at++;
                continue;
            }
            expect(']');
            return list;
        }
    }

    private String string() {
        expect('"');
        StringBuilder sb = new StringBuilder();
        while (true) {
            char c = peek();
            at++;
            if (c == '"') return sb.toString();
            if (c < 0x20) throw error("control character in string");
            if (c != '\\') {
                sb.append(c);
                continue;
            }
            char e = peek();
            at++;
            switch (e) {
                case '"', '\\', '/' -> sb.append(e);
                case 'b' -> sb.append('\b');
                case 'f' -> sb.append('\f');
                case 'n' -> sb.append('\n');
                case 'r' -> sb.append('\r');
                case 't' -> sb.append('\t');
                case 'u' -> {
                    if (at + 4 > s.length()) throw error("short \\u escape");
                    int v = 0;
                    for (int i = 0; i < 4; i++) {
                        int d = Character.digit(s.charAt(at++), 16);
                        if (d < 0) throw error("bad \\u escape");
                        v = v * 16 + d;
                    }
                    sb.append((char) v); // surrogate pairs combine naturally in UTF-16
                }
                default -> throw error("bad escape");
            }
        }
    }

    private Long integer() {
        int start = at;
        if (peek() == '-') at++;
        if (at >= s.length() || !Character.isDigit(s.charAt(at))) throw error("bad number");
        if (s.charAt(at) == '0' && at + 1 < s.length() && Character.isDigit(s.charAt(at + 1))) {
            throw error("leading zero");
        }
        while (at < s.length() && s.charAt(at) >= '0' && s.charAt(at) <= '9') at++;
        if (at < s.length() && ".eE".indexOf(s.charAt(at)) >= 0) throw error("only integers are supported");
        try {
            return Long.parseLong(s.substring(start, at));
        } catch (NumberFormatException ex) {
            throw error("integer out of range");
        }
    }
}
