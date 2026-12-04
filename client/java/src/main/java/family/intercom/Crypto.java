package family.intercom;

import com.google.gson.*;
import java.security.*;
import java.util.*;
import org.bouncycastle.asn1.*;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.x509.*;
import org.bouncycastle.crypto.*;
import org.bouncycastle.crypto.params.*;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.bouncycastle.crypto.hpke.*;

/** Explicit lightweight providers: never installs/replaces Android's global providers. */
public final class Crypto {
    public static final String SUITE="intercom-v4/MLKEM768-X25519/HKDF-SHA256/AES256GCM/Ed25519+MLDSA65";
    private static final SecureRandom RANDOM=new SecureRandom();
    private static final ASN1ObjectIdentifier ED25519=new ASN1ObjectIdentifier("1.3.101.112");
    private Crypto() {}
    public static byte[] random(int length) { byte[] b=new byte[length];RANDOM.nextBytes(b);return b; }
    public static byte[] hash(byte[] input) {
        try {return MessageDigest.getInstance("SHA-256").digest(input);} catch(Exception e){throw new IllegalStateException(e);}
    }
    public static String hex(byte[] input) {StringBuilder s=new StringBuilder();for(byte b:input)s.append(String.format(Locale.ROOT,"%02x",b&255));return s.toString();}
    public static String fingerprint(String publicKey) {return hex(hash(Wire.unb64(publicKey)));}
    public static byte[] spki(ASN1ObjectIdentifier oid,byte[] raw) {
        try{return new SubjectPublicKeyInfo(new AlgorithmIdentifier(oid),raw).getEncoded();}catch(Exception e){throw new IllegalArgumentException(e);}
    }
    private static byte[] raw(String encoded,ASN1ObjectIdentifier oid,int size) {
        try {
            byte[] bytes=Wire.unb64(encoded);
            SubjectPublicKeyInfo key=SubjectPublicKeyInfo.getInstance(ASN1Primitive.fromByteArray(bytes));
            if(!key.getAlgorithm().getAlgorithm().equals(oid) || key.getAlgorithm().getParameters()!=null ||
                !Arrays.equals(bytes,key.getEncoded()) || key.getPublicKeyData().getBytes().length!=size) throw new IllegalArgumentException("Wrong public key");
            return key.getPublicKeyData().getBytes();
        }catch(Exception e){throw new IllegalArgumentException("Invalid public key",e);}
    }
    public static final class SigningKey {
        private final Ed25519PrivateKeyParameters key;
        public SigningKey(){this(random(32));}
        public SigningKey(byte[] seed){if(seed.length!=32)throw new IllegalArgumentException("Ed25519 seed length");key=new Ed25519PrivateKeyParameters(seed,0);}
        public byte[] seed(){return key.getEncoded();}
        public String publicKey(){return Wire.b64(spki(ED25519,key.generatePublicKey().getEncoded()));}
        public String sign(byte[] data) {
            Ed25519Signer signer=new Ed25519Signer();signer.init(true,key);signer.update(data,0,data.length);return Wire.b64(signer.generateSignature());
        }
        public String sign(String context,JsonElement body){return sign(Wire.bytes(Wire.array(context,body)));}
    }
    public static boolean verify(String publicKey,byte[] data,String signature) {
        try {
            byte[] sig=Wire.unb64(signature);if(sig.length!=64)return false;
            Ed25519Signer signer=new Ed25519Signer();signer.init(false,new Ed25519PublicKeyParameters(raw(publicKey,ED25519,32),0));
            signer.update(data,0,data.length);return signer.verifySignature(sig);
        }catch(Exception e){return false;}
    }
    public static JsonObject verified(String key,String context,JsonObject signed) {
        JsonObject body=Wire.without(signed,"signature");
        if(!verify(key,Wire.bytes(Wire.array(context,body)),Wire.string(signed,"signature")))throw new SecurityException("Gateway signature rejected");
        return body;
    }
    public static final class RelayIdentity {
        public final SigningKey ed;
        private final MLDSAPrivateKeyParameters pq;
        public final String id,name;
        public RelayIdentity(String name){this(UUID.randomUUID().toString(),name,new SigningKey(),random(32));}
        public RelayIdentity(String id,String name,SigningKey ed,byte[] seed){
            if(seed.length!=32)throw new IllegalArgumentException("ML-DSA seed length");
            this.id=id;this.name=name;this.ed=ed;this.pq=new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65,seed);
        }
        public byte[] pqSeed(){return pq.getSeed();}
        public JsonObject card(){return Wire.object("v",4,"suite",SUITE,"id",id,"name",name,"ed",ed.publicKey(),"pq",
            Wire.b64(spki(NISTObjectIdentifiers.id_ml_dsa_65,pq.getPublicKey())));}
        public JsonObject sign(JsonElement body) {
            byte[] data=Wire.bytes(body);MLDSASigner signer=new MLDSASigner();signer.init(true,pq);signer.update(data,0,data.length);
            try{return Wire.object("ed",ed.sign(data),"pq",Wire.b64(signer.generateSignature()));}
            catch(CryptoException e){throw new IllegalStateException("ML-DSA signing failed",e);}
        }
    }
    public static boolean verifyDual(JsonObject card,JsonElement body,JsonObject signatures) {
        try{
            Wire.fields(card,"v","suite","id","name","ed","pq");
            Wire.fields(signatures,"ed","pq");
            if(Wire.integer(card,"v")!=4 || !Wire.string(card,"suite").equals(SUITE))return false;
            byte[] data=Wire.bytes(body);
            if(!verify(Wire.string(card,"ed"),data,Wire.string(signatures,"ed")))return false;
            MLDSASigner signer=new MLDSASigner();signer.init(false,new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65,raw(Wire.string(card,"pq"),NISTObjectIdentifiers.id_ml_dsa_65,1952)));
            signer.update(data,0,data.length);byte[] sig=Wire.unb64(Wire.string(signatures,"pq"));
            return sig.length==3309 && signer.verifySignature(sig);
        }catch(Exception e){return false;}
    }
    public static String relayFingerprint(JsonObject card) {
        try{
            String h=hex(MessageDigest.getInstance("SHA-384").digest(Wire.bytes(card)));
            return h.replaceAll("(.{4})(?!$)","$1 ");
        }catch(Exception e){throw new IllegalArgumentException(e);}
    }
    public static HPKE hpke(){return new HPKE(HPKE.mode_base,HPKE.kem_X_WING,HPKE.kdf_HKDF_SHA256,HPKE.aead_AES_GCM256);}
}
