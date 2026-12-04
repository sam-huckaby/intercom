package family.intercom;
import com.google.gson.*;
import java.net.URI;
import java.util.UUID;

/** Address bootstrap is provisional; the human must verify its SAS in the
 * trusted administrator UI before checking approval/connecting. */
final class AddressPairing {
    static URI origin(String address,boolean allowHTTP){
        String text=address.trim();
        URI uri=Models.origin(text.contains("://")?text:(allowHTTP?"http://":"https://")+text,allowHTTP);
        if(uri.getScheme().equals("http")&&uri.getPort()==-1)uri=URI.create(uri.toString()+":3210");
        return uri;
    }
    static JsonObject prepare(JsonObject current,URI origin,String name){
        String trimmed=name.trim();
        if(trimmed.isEmpty()||trimmed.length()>80)throw new IllegalArgumentException("Device name length");
        if(current.has("seed")){
            if(!current.has("pairing")||!Wire.string(current,"origin").equals(origin.toString())||
                !Wire.string(current.getAsJsonObject("pairing").getAsJsonObject("request"),"name").equals(trimmed))
                throw new IllegalStateException("Identity already exists; never silently replace it");
            return current.deepCopy();
        }
        Crypto.SigningKey key=new Crypto.SigningKey();String nonce=Wire.b64(Crypto.random(32));
        JsonObject caps=Wire.object("composeText",true,"captureAudio",false,"captureImage",false,"captureVideo",false,
            "displayText",true,"displayImages",true,"playAudio",true,"playVideo",true);
        JsonObject request=Wire.object("protocol",4,"requestId",UUID.randomUUID().toString(),"name",trimmed,"publicKey",key.publicKey(),
            "scope","device","capabilities",caps,"commitment",hash(Wire.array("intercom-v4/pairing-commitment",nonce)));
        return Wire.object("origin",origin.toString(),"scope","device","seed",Wire.b64(key.seed()),
            "pairing",Wire.object("request",request,"clientNonce",nonce));
    }
    static String hash(JsonElement value){return Crypto.hex(Crypto.hash(Wire.bytes(value)));}
    static JsonObject packet(JsonObject profile){
        JsonObject request=profile.getAsJsonObject("pairing").getAsJsonObject("request").deepCopy();
        request.addProperty("signature",key(profile).sign("intercom-v4/pairing-request",request));return request;
    }
    private static Crypto.SigningKey key(JsonObject p){return new Crypto.SigningKey(Wire.unb64(Wire.string(p,"seed")));}
    static JsonObject offer(JsonObject profile,JsonObject signed){
        JsonObject pairing=profile.getAsJsonObject("pairing"),previous=pairing.getAsJsonObject("offer");
        if(previous!=null&&!Wire.canonical(previous).equals(Wire.canonical(signed)))throw new SecurityException("Pairing offer changed");
        String gateway=Wire.string(signed,"gatewayPublicKey");
        JsonObject offer=Crypto.verified(gateway,"intercom-v4/pairing-offer",signed);
        Wire.fields(offer,"protocol","pairingId","gatewayId","gatewayPublicKey","request","serverNonce","expiresAt");
        Models.uuid(Wire.string(offer,"pairingId"));Models.uuid(Wire.string(offer,"gatewayId"));
        if(Wire.integer(offer,"protocol")!=4||!Wire.canonical(offer.get("request")).equals(Wire.canonical(pairing.get("request")))||
            Wire.integer(offer,"expiresAt")<=System.currentTimeMillis()||Wire.integer(offer,"expiresAt")>System.currentTimeMillis()+600000||
            Wire.unb64(Wire.string(offer,"serverNonce")).length!=32)throw new SecurityException("Pairing offer mismatch");
        JsonObject next=profile.deepCopy();
        next.addProperty("gatewayKey",gateway);next.add("gatewayId",offer.get("gatewayId"));
        next.getAsJsonObject("pairing").add("offer",signed.deepCopy());return next;
    }
    static JsonObject confirmation(JsonObject profile){
        JsonObject pairing=profile.getAsJsonObject("pairing"),offer=pairing.getAsJsonObject("offer");
        JsonObject body=Wire.object("pairingId",offer.get("pairingId"),"offerHash",hash(offer),"clientNonce",pairing.get("clientNonce"));
        body.addProperty("signature",key(profile).sign("intercom-v4/pairing-confirm",body));return body;
    }
    static JsonObject answer(JsonObject profile,JsonObject signed){
        JsonObject pairing=profile.getAsJsonObject("pairing"),offer=pairing.getAsJsonObject("offer");
        JsonObject body=Crypto.verified(Wire.string(profile,"gatewayKey"),"intercom-v4/pairing-answer",signed);
        Wire.fields(body,"protocol","enrollmentId","gatewayId","gatewayPublicKey","offer","clientNonce","expiresAt","code");
        String code=String.format(java.util.Locale.ROOT,"%06d",Long.parseLong(hash(Wire.without(body,"code")).substring(0,12),16)%1000000);
        if(Wire.integer(body,"protocol")!=4||!Wire.string(body,"gatewayId").equals(Wire.string(profile,"gatewayId"))||
            !Wire.string(body,"enrollmentId").equals(Wire.string(offer,"pairingId"))||
            !Wire.string(body,"gatewayPublicKey").equals(Wire.string(profile,"gatewayKey"))||!Wire.canonical(body.get("offer")).equals(Wire.canonical(offer))||
            !Wire.string(body,"clientNonce").equals(Wire.string(pairing,"clientNonce"))||Wire.integer(body,"expiresAt")!=Wire.integer(offer,"expiresAt")||
            Wire.integer(body,"expiresAt")<=System.currentTimeMillis()||!code.equals(Wire.string(body,"code")))throw new SecurityException("Pairing transcript mismatch");
        JsonObject next=profile.deepCopy();next.addProperty("enrollmentId",Models.uuid(Wire.string(body,"enrollmentId")));next.addProperty("code",code);
        next.addProperty("pairingMethod","address");next.remove("pairing");return next;
    }
}
