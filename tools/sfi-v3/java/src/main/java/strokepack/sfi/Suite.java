package strokepack.sfi;

/**
 * AES-256-CTR with HKDF and HMAC over one of two hashes. Ids 1 and 2 belong to
 * format version 2.
 */
public enum Suite {
    SHA384(3, "aes-256-ctr-sha384", "HmacSHA384", 48),
    SHA512(4, "aes-256-ctr-sha512", "HmacSHA512", 64);

    private final int id;
    private final String label;
    private final String hmac;
    private final int tagBytes;

    Suite(int id, String label, String hmac, int tagBytes) {
        this.id = id;
        this.label = label;
        this.hmac = hmac;
        this.tagBytes = tagBytes;
    }

    public int id() {
        return id;
    }

    /** The name in the format document, such as "aes-256-ctr-sha384". */
    public String label() {
        return label;
    }

    String hmac() {
        return hmac;
    }

    /** The full HMAC output, never truncated. */
    public int tagBytes() {
        return tagBytes;
    }

    /** Null for an unknown id. */
    static Suite byId(int id) {
        for (Suite s : values()) {
            if (s.id == id) {
                return s;
            }
        }
        return null;
    }
}
