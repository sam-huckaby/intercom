package family.intercom;

import com.google.gson.*;
import java.net.URI;
import java.util.*;

public final class Models {
    private Models(){}
    static String uuid(String value){if(!UUID.fromString(value).toString().equalsIgnoreCase(value))throw new IllegalArgumentException("UUID required");return value;}
    public static final class Destination {
        public final String deviceId,peerId;
        public Destination(String deviceId){this(deviceId,null);}
        public Destination(String deviceId,String peerId){this.deviceId=uuid(deviceId);this.peerId=peerId==null?null:uuid(peerId);}
        JsonObject json(){JsonObject o=Wire.object("deviceId",deviceId);if(peerId!=null)o.addProperty("peerId",peerId);return o;}
    }
    public static final class MessageRef {
        public final String id,sourceId,peerId;
        public MessageRef(String id,String sourceId,String peerId){this.id=uuid(id);this.sourceId=uuid(sourceId);this.peerId=peerId==null?null:uuid(peerId);}
        public String storageKey(){return Crypto.hex(Crypto.hash(Wire.bytes(json())));}
        JsonObject json(){JsonObject o=Wire.object("id",id,"sourceId",sourceId);if(peerId!=null)o.addProperty("peerId",peerId);return o;}
        static MessageRef parse(JsonObject o){return new MessageRef(Wire.string(o,"id"),Wire.string(o,"sourceId"),o.has("peerId")?Wire.string(o,"peerId"):null);}
    }
    public static final class Attachment {
        public final String mime;
        private final byte[] data;
        public Attachment(String mime,byte[] data){
            if(!Arrays.asList("image/jpeg","image/png","image/webp","audio/mpeg","audio/mp4","audio/ogg","audio/wav","video/mp4","video/webm").contains(mime)
                ||data.length==0||data.length>8*1024*1024)throw new IllegalArgumentException("Unsupported attachment");
            this.mime=mime;this.data=data.clone();
        }
        public byte[] bytes(){return data.clone();}
        JsonObject json(){return Wire.object("mime",mime,"size",data.length,"sha256",Crypto.hex(Crypto.hash(data)),"base64",Wire.b64(data));}
    }
    public static final class PreparedMessage {
        public final String id;
        private final JsonObject body;
        PreparedMessage(JsonObject body){this.id=uuid(Wire.string(body,"id"));this.body=body.deepCopy();}
        public JsonObject content(){return body.deepCopy();}
    }
    public static final class DeliveryResult {
        public final String id,delivery;
        public final SdkException.Acceptance failure;
        public final boolean accepted;
        private final JsonObject details;
        DeliveryResult(JsonObject value){
            id=uuid(Wire.string(value,"id"));delivery=Wire.string(value,"delivery");details=value.deepCopy();
            accepted=Wire.string(value,"acceptance").equals("accepted");
            failure=accepted?null:Wire.string(value,"acceptance").equals("rejected")?SdkException.Acceptance.REJECTED:SdkException.Acceptance.UNCONFIRMED;
        }
        public JsonObject details(){return details.deepCopy();}
        /** Pure foreground presentation: no timers, polling, or notifications. */
        public String label(long now){
            if(delivery.equals("opened"))return "Opened";
            if(delivery.equals("delivered"))return "Delivered";
            if(delivery.equals("canceled"))return "Canceled";
            if(failure==SdkException.Acceptance.REJECTED)return "Failed";
            if(!accepted||delivery.equals("expired")||details.has("archivedAt")&&now-Wire.integer(details,"archivedAt")>=60000)return "Delivery unconfirmed";
            return "Delivering…";
        }
    }
    public static final class ReceivedMessage {
        public final MessageRef reference;
        public final String text;
        private final byte[] attachment;
        private final JsonObject metadata;
        ReceivedMessage(JsonObject metadata,byte[] attachment){this.reference=MessageRef.parse(metadata);this.text=Wire.string(metadata,"text");this.metadata=metadata.deepCopy();this.attachment=attachment==null?null:attachment.clone();}
        public byte[] attachment(){return attachment==null?null:attachment.clone();}
        public JsonObject metadata(){return metadata.deepCopy();}
    }
    public static final class Device {
        public final String id,name,peerId;
        public final boolean canSend;
        private final JsonObject details;
        Device(JsonObject value){id=uuid(Wire.string(value,"id"));name=Wire.string(value,"name");peerId=value.has("peerId")?uuid(Wire.string(value,"peerId")):null;canSend=value.get("canSend").getAsBoolean();details=value.deepCopy();}
        public JsonObject details(){return details.deepCopy();}
        public Destination destination(){return new Destination(id,peerId);}
    }
    public static final class Directory {
        public final List<Device> devices;
        public final long attachmentBytes;
        Directory(JsonObject o){
            Wire.fields(o,"deviceId","gatewayId","household","attachmentBytes","devices","remoteDevices");
            List<Device> d=new ArrayList<>();
            for(String key:Arrays.asList("devices","remoteDevices"))for(JsonElement item:o.getAsJsonArray(key))d.add(new Device(item.getAsJsonObject()));
            devices=Collections.unmodifiableList(d);attachmentBytes=Wire.integer(o,"attachmentBytes");
        }
    }
    public static final class Invitation {
        final JsonObject value;
        public final URI lanOrigin;
        public final String gatewayId,gatewayKey,scope;
        final boolean allowLoopbackRelayTest;
        public Invitation(byte[] json,boolean allowPlaintextLan) {
            this(json,allowPlaintextLan,false);
        }
        public Invitation(byte[] json,boolean allowPlaintextLan,boolean allowLoopbackRelayTest) {
            this.allowLoopbackRelayTest=allowLoopbackRelayTest;
            value=Wire.parse(json).getAsJsonObject();
            Wire.fields(value,"protocol","invitationId","secret","expiresAt","gatewayId","gatewayPublicKey","gatewayKeyFingerprint","lanUrl","scope","relay");
            if(Wire.integer(value,"protocol")!=4 || Wire.integer(value,"expiresAt")<=System.currentTimeMillis())throw new IllegalArgumentException("Expired/unsupported invitation");
            lanOrigin=origin(Wire.string(value,"lanUrl"),allowPlaintextLan);
            gatewayId=uuid(Wire.string(value,"gatewayId"));gatewayKey=Wire.string(value,"gatewayPublicKey");scope=Wire.string(value,"scope");
            uuid(Wire.string(value,"invitationId"));
            if(!Crypto.fingerprint(gatewayKey).equals(Wire.string(value,"gatewayKeyFingerprint")))throw new SecurityException("Gateway fingerprint mismatch");
            if(!Arrays.asList("device","phone","lan-test").contains(scope))throw new IllegalArgumentException("Unsupported device scope");
        }
    }
    static URI origin(String url,boolean allowHttp){
        URI u=URI.create(url);
        if(u.getHost()==null||u.getUserInfo()!=null||u.getQuery()!=null||u.getFragment()!=null ||
            !(u.getPath().isEmpty()||u.getPath().equals("/")) ||
            !(u.getScheme().equals("https")||allowHttp&&u.getScheme().equals("http")))throw new IllegalArgumentException("Explicit HTTP(S) origin required");
        return URI.create(u.getScheme()+"://"+u.getRawAuthority());
    }
}
