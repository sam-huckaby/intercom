package family.intercom;
import com.google.gson.*;
import java.net.URI;
import java.util.UUID;

/** A lane is serialized across signing and HTTP completion. Use a second lane for watches. */
final class LanSession {
    final Transport transport;
    private String sessionId;
    private long expires,sequence,responseSequence;
    LanSession(Transport transport){this.transport=transport;}
    synchronized void reset(){sessionId=null;transport.cancel();}
    synchronized void connect(JsonObject identity,Crypto.SigningKey key) {
        URI origin=URI.create(Wire.string(identity,"origin"));String device=Wire.string(identity,"deviceId"),gatewayKey=Wire.string(identity,"gatewayKey");
        String challenge=Wire.b64(Crypto.random(32));
        JsonObject hello=Crypto.verified(gatewayKey,"intercom-v4/handshake-answer",transport.post(origin,"/api/v4/session/challenge",Wire.object("deviceId",device,"challenge",challenge)));
        Wire.fields(hello,"protocol","suite","transport","sessionId","deviceId","gatewayId","deviceKeyFingerprint","gatewayKeyFingerprint","clientChallenge","serverChallenge","expiresAt");
        if(Wire.integer(hello,"protocol")!=4||!Wire.string(hello,"suite").equals("Ed25519")||!Wire.string(hello,"transport").equals("lan")||
            !Wire.string(hello,"deviceId").equals(device)||!Wire.string(hello,"gatewayId").equals(Wire.string(identity,"gatewayId"))||
            !Wire.string(hello,"clientChallenge").equals(challenge)||!Wire.string(hello,"deviceKeyFingerprint").equals(Crypto.fingerprint(key.publicKey()))||
            !Wire.string(hello,"gatewayKeyFingerprint").equals(Crypto.fingerprint(gatewayKey))||
            Wire.unb64(Wire.string(hello,"serverChallenge")).length!=32||Wire.integer(hello,"expiresAt")<=System.currentTimeMillis()||
            Wire.integer(hello,"expiresAt")>System.currentTimeMillis()+30000)throw new SecurityException("Handshake binding rejected");
        String id=Models.uuid(Wire.string(hello,"sessionId"));
        JsonObject ready=Crypto.verified(gatewayKey,"intercom-v4/session-ready",transport.post(origin,"/api/v4/session/confirm",
            Wire.object("sessionId",id,"signature",key.sign("intercom-v4/handshake-confirm",hello))));
        Wire.fields(ready,"protocol","sessionId","expiresAt");
        if(Wire.integer(ready,"protocol")!=4||!Wire.string(ready,"sessionId").equals(id)||Wire.integer(ready,"expiresAt")<=System.currentTimeMillis()||
            Wire.integer(ready,"expiresAt")>System.currentTimeMillis()+900000)throw new SecurityException("Session binding rejected");
        sessionId=id;expires=Wire.integer(ready,"expiresAt");sequence=responseSequence=0;
    }
    synchronized JsonElement rpc(JsonObject identity,Crypto.SigningKey key,String operation,JsonObject body) {
        if(sessionId==null||expires-System.currentTimeMillis()<1000)connect(identity,key);
        String requestId=UUID.randomUUID().toString();
        JsonObject packet=Wire.object("protocol",4,"sessionId",sessionId,"sequence",++sequence,"requestId",requestId,"operation",operation,"body",body);
        packet.addProperty("signature",key.sign("intercom-v4/request",packet));
        JsonObject response;
        try{response=Crypto.verified(Wire.string(identity,"gatewayKey"),"intercom-v4/response",
            transport.post(URI.create(Wire.string(identity,"origin")),"/api/v4/rpc",packet));}
        catch(RuntimeException e){sessionId=null;throw e;}
        Wire.fields(response,"protocol","sessionId","sequence","requestId","ok","result","error");
        if(Wire.integer(response,"protocol")!=4||!Wire.string(response,"sessionId").equals(sessionId)||!Wire.string(response,"requestId").equals(requestId)||
            Wire.integer(response,"sequence")<=responseSequence)throw new SecurityException("Response binding/replay rejected");
        responseSequence=Wire.integer(response,"sequence");
        if(!response.get("ok").getAsBoolean())throw SdkException.from(response.getAsJsonObject("error"));
        return response.get("result");
    }
}
