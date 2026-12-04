package family.intercom;
import com.google.gson.*;
import java.nio.file.*;
import java.util.*;
import org.bouncycastle.crypto.*;
import org.bouncycastle.crypto.hpke.*;

/** Emits only PUBLIC test identities; run Node's verifier on the result. */
public final class Probe {
    public static void main(String[] args)throws Exception{
        JsonObject f=Wire.parse(Files.readAllBytes(Paths.get(args[0]))).getAsJsonObject();
        for(JsonElement vector:f.getAsJsonArray("canonical")) {
            JsonObject v=vector.getAsJsonObject();
            if(!Wire.canonical(Wire.parse(Wire.string(v,"input").getBytes("UTF-8"))).equals(Wire.string(v,"output")))throw new AssertionError("JCS vector");
        }
        for(JsonElement invalid:f.getAsJsonArray("invalid")){
            boolean rejected=false;try{Wire.parse(invalid.getAsString().getBytes("UTF-8"));}catch(Exception e){rejected=true;}
            if(!rejected)throw new AssertionError("Accepted invalid JSON: "+invalid);
        }
        JsonObject lan=f.getAsJsonObject("lan"),relay=f.getAsJsonObject("relay"),h=f.getAsJsonObject("hpke");
        if(!Crypto.verify(Wire.string(lan,"publicKey"),Wire.bytes(Wire.array("intercom-v4/fixture",f.get("body"))),Wire.string(lan,"signature")))throw new AssertionError("Node LAN signature");
        if(!Crypto.verifyDual(relay.getAsJsonObject("card"),f.get("body"),relay.getAsJsonObject("signature")))throw new AssertionError("Node dual signature");
        HPKE suite=Crypto.hpke();
        AsymmetricCipherKeyPair keys=suite.deserializePrivateKey(Wire.unb64(Wire.string(h,"privateKey")),Wire.unb64(Wire.string(h,"publicKey")));
        HPKEContext receiver=suite.setupBaseR(Wire.unb64(Wire.string(h,"enc")),keys,Wire.unb64(Wire.string(h,"info")));
        if(!Arrays.equals(receiver.open(Wire.unb64(Wire.string(h,"aad")),Wire.unb64(Wire.string(h,"ciphertext"))),Wire.unb64(Wire.string(h,"plaintext"))))throw new AssertionError("Node HPKE");
        HPKEContextWithEncapsulation sender=suite.setupBaseS(suite.deserializePublicKey(Wire.unb64(Wire.string(h,"publicKey"))),Wire.unb64(Wire.string(h,"info")));
        Crypto.SigningKey key=new Crypto.SigningKey();Crypto.RelayIdentity identity=new Crypto.RelayIdentity("Java probe");
        JsonObject output=Wire.object("lanPublicKey",key.publicKey(),"lanSignature",key.sign("intercom-v4/fixture",f.get("body")),
            "card",identity.card(),"dualSignature",identity.sign(f.get("body")),"enc",Wire.b64(sender.getEncapsulation()),
            "ciphertext",Wire.b64(sender.seal(Wire.unb64(Wire.string(h,"aad")),Wire.unb64(Wire.string(h,"plaintext")))));
        Files.createDirectories(Paths.get(args[1]).getParent());Files.write(Paths.get(args[1]),Wire.bytes(output));
        System.out.println("Java verified Node JCS, Ed25519, ML-DSA-65 and hybrid HPKE.");
    }
}
