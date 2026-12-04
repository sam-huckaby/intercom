package family.intercom;

/** Never infer rejection from an unsigned HTTP error or a network timeout. */
public class SdkException extends RuntimeException {
    public enum Acceptance { REJECTED, UNCONFIRMED }
    public final String code;
    public final Acceptance acceptance;
    public SdkException(String code,String message,Acceptance acceptance){super(message);this.code=code;this.acceptance=acceptance;}
    public SdkException(String code,Acceptance acceptance,Throwable cause){super(code,cause);this.code=code;this.acceptance=acceptance;}
    static SdkException from(com.google.gson.JsonObject error) {
        Wire.fields(error,"code","message","acceptance","retry");
        String acceptance=Wire.string(error,"acceptance");
        if(!Wire.string(error,"retry").equals("explicit")||!(acceptance.equals("rejected")||acceptance.equals("unconfirmed")))throw new IllegalArgumentException("Invalid signed error");
        return new SdkException(Wire.string(error,"code"),Wire.string(error,"message"),
            Wire.string(error,"acceptance").equals("rejected")?Acceptance.REJECTED:Acceptance.UNCONFIRMED);
    }
}
