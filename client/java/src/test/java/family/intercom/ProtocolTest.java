package family.intercom;
import org.junit.Test;
import static org.junit.Assert.*;
import com.google.gson.*;
import java.util.*;
import java.nio.file.*;
import javax.crypto.spec.SecretKeySpec;

public class ProtocolTest {
    @Test public void addressPairingPinsBeforeRevealAndVerifiesShortCode() {
        JsonObject staged=AddressPairing.prepare(new JsonObject(),AddressPairing.origin("gateway.local",true),"Kitchen");
        assertEquals("http://gateway.local:3210",Wire.string(staged,"origin"));
        JsonObject request=staged.getAsJsonObject("pairing").getAsJsonObject("request");
        Crypto.SigningKey gateway=new Crypto.SigningKey();
        JsonObject unsigned=Wire.object("protocol",4,"pairingId",UUID.randomUUID().toString(),"gatewayId",UUID.randomUUID().toString(),
            "gatewayPublicKey",gateway.publicKey(),"request",request,"serverNonce",Wire.b64(Crypto.random(32)),"expiresAt",System.currentTimeMillis()+600000);
        JsonObject offer=unsigned.deepCopy();offer.addProperty("signature",gateway.sign("intercom-v4/pairing-offer",unsigned));
        JsonObject pinned=AddressPairing.offer(staged,offer);
        JsonObject altered=unsigned.deepCopy();altered.addProperty("serverNonce",Wire.b64(Crypto.random(32)));
        altered.addProperty("signature",gateway.sign("intercom-v4/pairing-offer",altered));
        try{AddressPairing.offer(pinned,altered);fail("Changed offer accepted");}catch(SecurityException expected){}
        JsonObject transcript=Wire.object("protocol",4,"enrollmentId",unsigned.get("pairingId"),"gatewayId",unsigned.get("gatewayId"),
            "gatewayPublicKey",gateway.publicKey(),"offer",offer,"clientNonce",staged.getAsJsonObject("pairing").get("clientNonce"),"expiresAt",unsigned.get("expiresAt"));
        String code=String.format(Locale.ROOT,"%06d",Long.parseLong(AddressPairing.hash(transcript).substring(0,12),16)%1000000);
        JsonObject answer=transcript.deepCopy();answer.addProperty("code",code);answer.addProperty("signature",gateway.sign("intercom-v4/pairing-answer",answer));
        assertEquals(code,Wire.string(AddressPairing.answer(pinned,answer),"code"));
        JsonObject bad=transcript.deepCopy();bad.addProperty("code",code.equals("000000")?"111111":"000000");
        bad.addProperty("signature",gateway.sign("intercom-v4/pairing-answer",bad));
        try{AddressPairing.answer(pinned,bad);fail("Incorrect signed short code accepted");}catch(SecurityException expected){}
        JsonObject changedId=transcript.deepCopy();changedId.addProperty("enrollmentId",UUID.randomUUID().toString());
        String changedCode=String.format(Locale.ROOT,"%06d",Long.parseLong(AddressPairing.hash(changedId).substring(0,12),16)%1000000);
        changedId.addProperty("code",changedCode);changedId.addProperty("signature",gateway.sign("intercom-v4/pairing-answer",changedId));
        try{AddressPairing.answer(pinned,changedId);fail("Post-reveal code salt accepted");}catch(SecurityException expected){}
        try{AddressPairing.prepare(pinned,AddressPairing.origin("different.local",true),"Kitchen");fail("Silent key replacement");}catch(IllegalStateException expected){}
    }
    private static final class Gateway implements Transport {
        final Crypto.SigningKey gateway=new Crypto.SigningKey(),client=new Crypto.SigningKey();
        final String device=UUID.randomUUID().toString(),home=UUID.randomUUID().toString(),session=UUID.randomUUID().toString();
        final JsonObject profile=Wire.object("origin","http://127.0.0.1","deviceId",device,"gatewayId",home,"gatewayKey",gateway.publicKey());
        JsonObject last;boolean replay,wrongRequest,wrongContext;
        int sequence;
        JsonObject signed(String context,JsonObject body){JsonObject copy=body.deepCopy();copy.addProperty("signature",gateway.sign(context,body));return copy;}
        public JsonObject post(java.net.URI origin,String path,JsonObject body) {
            if(path.endsWith("/challenge"))return signed(wrongContext?"wrong-context":"intercom-v4/handshake-answer",Wire.object("protocol",4,"suite","Ed25519","transport","lan",
                "sessionId",session,"deviceId",device,"gatewayId",home,"deviceKeyFingerprint",Crypto.fingerprint(client.publicKey()),
                "gatewayKeyFingerprint",Crypto.fingerprint(gateway.publicKey()),"clientChallenge",body.get("challenge"),"serverChallenge",Wire.b64(Crypto.random(32)),
                "expiresAt",System.currentTimeMillis()+30000));
            if(path.endsWith("/confirm"))return signed("intercom-v4/session-ready",Wire.object("protocol",4,"sessionId",session,"expiresAt",System.currentTimeMillis()+900000));
            assertTrue(Crypto.verify(client.publicKey(),Wire.bytes(Wire.array("intercom-v4/request",Wire.without(body,"signature"))),Wire.string(body,"signature")));
            if(replay&&last!=null)return last;
            last=signed("intercom-v4/response",Wire.object("protocol",4,"sessionId",session,"sequence",++sequence,
                "requestId",wrongRequest?UUID.randomUUID().toString():Wire.string(body,"requestId"),"ok",true,"result",Wire.object("ok",true)));
            return last;
        }
        public void cancel(){}
    }
    @Test public void signedResponsesStillRequireFreshBinding(){
        Gateway gateway=new Gateway();LanSession lane=new LanSession(gateway);
        lane.rpc(gateway.profile,gateway.client,"directory.list",new JsonObject());
        gateway.replay=true;
        try{lane.rpc(gateway.profile,gateway.client,"directory.list",new JsonObject());fail("Signed replay accepted");}catch(SecurityException expected){}
        gateway=new Gateway();gateway.wrongRequest=true;lane=new LanSession(gateway);
        try{lane.rpc(gateway.profile,gateway.client,"directory.list",new JsonObject());fail("Foreign request accepted");}catch(SecurityException expected){}
        gateway=new Gateway();gateway.wrongContext=true;lane=new LanSession(gateway);
        try{lane.rpc(gateway.profile,gateway.client,"directory.list",new JsonObject());fail("Wrong context accepted");}catch(SecurityException expected){}
    }
    @Test public void invalidJSON()throws Exception {
        for(String input:Arrays.asList("{\"a\":1,\"\\u0061\":2}","{\"nested\":{\"x\":1,\"x\":2}}","\"\\ud800\"","\"\\udc00\"","[1,]","{}{}","{\"a\":NaN}")) {
            try{Wire.parse(input.getBytes("UTF-8"));fail(input);}catch(IllegalArgumentException expected){}
        }
        try{Wire.parse(new byte[]{(byte)0xc0,(byte)0xaf});fail();}catch(IllegalArgumentException expected){}
        String deep="0";for(int i=0;i<34;i++)deep="["+deep+"]";
        try{Wire.parse(deep.getBytes("UTF-8"));fail();}catch(IllegalArgumentException expected){}
    }
    @Test public void base64IsCanonical(){
        for(String invalid:Arrays.asList("AA=","AA+","AB","a"))try{Wire.unb64(invalid);fail(invalid);}catch(IllegalArgumentException expected){}
        assertArrayEquals(new byte[]{0},Wire.unb64("AA"));
    }
    @Test public void contextAndKeyPinning(){
        Crypto.SigningKey key=new Crypto.SigningKey(),foreign=new Crypto.SigningKey();
        JsonObject body=Wire.object("a",1);
        String signature=key.sign("request",body);
        assertTrue(Crypto.verify(key.publicKey(),Wire.bytes(Wire.array("request",body)),signature));
        assertFalse(Crypto.verify(key.publicKey(),Wire.bytes(Wire.array("response",body)),signature));
        assertFalse(Crypto.verify(foreign.publicKey(),Wire.bytes(Wire.array("request",body)),signature));
        assertFalse(Crypto.verify(key.publicKey(),Wire.bytes(Wire.array("request",Wire.object("a",2))),signature));
    }
    @Test public void bothRelaySignaturesMandatory(){
        Crypto.RelayIdentity identity=new Crypto.RelayIdentity("Test");
        JsonObject body=Wire.object("v",4),signatures=identity.sign(body);
        assertTrue(Crypto.verifyDual(identity.card(),body,signatures));
        JsonObject bad=signatures.deepCopy();bad.addProperty("pq",Wire.b64(new byte[3309]));
        assertFalse(Crypto.verifyDual(identity.card(),body,bad));
        bad=signatures.deepCopy();bad.addProperty("ed",Wire.b64(new byte[64]));
        assertFalse(Crypto.verifyDual(identity.card(),body,bad));
        assertFalse(Crypto.verifyDual(identity.card(),Wire.object("v",3),signatures));
    }
    @Test public void journalPreservesEvidenceAndDedupAfterReopen()throws Exception {
        BlobStore.Memory storage=new BlobStore.Memory();Journal journal=new Journal(storage);
        String id=UUID.randomUUID().toString(),source=UUID.randomUUID().toString();
        Models.PreparedMessage prepared=new Models.PreparedMessage(Wire.object("id",id,"destination",Wire.object("deviceId",source),"text","hello"));
        journal.prepare(prepared);
        journal.status(id,Wire.object("acceptance","unconfirmed","delivery","pending"));
        journal.status(id,Wire.object("acceptance","rejected","delivery","pending"));
        assertEquals("unconfirmed",Wire.parse(storage.load()).getAsJsonObject().getAsJsonObject("outgoing").getAsJsonObject(id).getAsJsonObject("status").get("acceptance").getAsString());
        journal.status(id,Wire.object("acceptance","accepted","delivery","opened"));
        journal.status(id,Wire.object("acceptance","unconfirmed","delivery","pending"));
        JsonObject status=Wire.parse(storage.load()).getAsJsonObject().getAsJsonObject("outgoing").getAsJsonObject(id).getAsJsonObject("status");
        assertEquals("accepted",status.get("acceptance").getAsString());assertEquals("opened",status.get("delivery").getAsString());
        Models.ReceivedMessage message=new Models.ReceivedMessage(Wire.object("id",id,"sourceId",source,"text","hello","attachment",null),null);
        assertTrue(journal.received(message));
        try{journal.evictPayload(message.reference);fail();}catch(IllegalStateException expected){}
        journal.acknowledged(message.reference);journal.evictPayload(message.reference);
        Journal restored=new Journal(storage);
        assertFalse(restored.received(message));assertTrue(restored.cachedMessages().isEmpty());
        Models.ReceivedMessage changed=new Models.ReceivedMessage(Wire.object("id",id,"sourceId",source,"text","changed","attachment",null),null);
        try{restored.received(changed);fail();}catch(SecurityException expected){}
    }
    @Test public void encryptedSnapshotRejectsTampering()throws Exception {
        Path directory=Files.createTempDirectory("intercom-java-storage-"),file=directory.resolve("journal.bin");
        try{
            BlobStore store=new BlobStore.EncryptedFile(file.toFile(),new SecretKeySpec(Crypto.random(32),"AES"));
            byte[] payload=Wire.bytes(Wire.object("secret","private"));
            store.save(payload);assertArrayEquals(payload,store.load());
            byte[] encrypted=Files.readAllBytes(file);assertFalse(new String(encrypted,"UTF-8").contains("private"));
            encrypted[encrypted.length-1]^=1;Files.write(file,encrypted);
            try{store.load();fail();}catch(Exception expected){}
        }finally{Files.deleteIfExists(file);Files.deleteIfExists(directory);}
    }
}
