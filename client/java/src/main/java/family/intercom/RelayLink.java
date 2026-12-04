package family.intercom;

import com.google.gson.*;
import org.bouncycastle.crypto.*;
import org.bouncycastle.crypto.hpke.*;
import org.java_websocket.client.WebSocketClient;
import org.java_websocket.drafts.Draft_6455;
import org.java_websocket.protocols.Protocol;
import org.java_websocket.handshake.ServerHandshake;
import javax.net.ssl.SSLParameters;
import java.net.URI;
import java.io.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

/** Initiating personal-gateway endpoint. Only the independently pinned household may answer. */
public final class RelayLink implements AutoCloseable {
    private final JsonObject config,home;
    private final Crypto.RelayIdentity identity;
    private final URI origin;
    private Socket socket;
    private final Map<String,Session> sessions=new ConcurrentHashMap<>();
    private final Map<String,Pending> pending=new ConcurrentHashMap<>();
    private final ScheduledExecutorService clock=Executors.newSingleThreadScheduledExecutor(r->{Thread t=new Thread(r,"intercom-relay-deadlines");t.setDaemon(true);return t;});
    private final ExecutorService reader=Executors.newSingleThreadExecutor(r->{Thread t=new Thread(r,"intercom-relay-reader");t.setDaemon(true);return t;});
    private volatile Session preferred;
    private volatile boolean closed;
    private static final int CHUNK=49152;
    private static final class Pending {
        final Session session;final CompletableFuture<JsonElement> result=new CompletableFuture<>();volatile boolean sent;
        Pending(Session session){this.session=session;}
    }
    private static final class Stream {
        final int total;final long deadline;int index;final ByteArrayOutputStream data=new ByteArrayOutputStream();
        Stream(int total,long deadline){this.total=total;this.deadline=deadline;}
    }
    private static final class Session {
        final String id=UUID.randomUUID().toString();
        final long expires=System.currentTimeMillis()+300000;
        final HPKE hpke=Crypto.hpke();
        final AsymmetricCipherKeyPair keys=hpke.generatePrivateKey();
        final CompletableFuture<Void> ready=new CompletableFuture<>();
        final Map<String,CompletableFuture<Void>> credits=new ConcurrentHashMap<>();
        final Map<String,Stream> streams=new HashMap<>();
        final ExecutorService send=Executors.newSingleThreadExecutor(r->{Thread t=new Thread(r,"intercom-relay-streams");t.setDaemon(true);return t;});
        final Object sealLock=new Object();
        JsonObject hello;
        HPKEContextWithEncapsulation sender;
        HPKEContext receiver;
    }
    static Crypto.RelayIdentity phone(JsonObject identity){
        JsonObject p=identity.getAsJsonObject("phone");
        return new Crypto.RelayIdentity(Wire.string(p,"id"),Wire.string(p,"name"),new Crypto.SigningKey(Wire.unb64(Wire.string(p,"edSeed"))),Wire.unb64(Wire.string(p,"pqSeed")));
    }
    private static URI relayOrigin(String url,boolean allowTest){
        URI result=Models.origin(url,allowTest);
        if(!result.getScheme().equals("https")&&!(allowTest&&Arrays.asList("127.0.0.1","localhost","[::1]","::1").contains(result.getHost())))throw new SecurityException("HTTPS required for relay");
        return result;
    }
    static JsonObject bootstrap(JsonObject invitation,boolean allowTest){
        JsonObject relay=invitation.getAsJsonObject("relay").deepCopy();
        URI origin=relayOrigin(Wire.string(relay,"url"),allowTest);
        if(!relay.has("gatewayCard")||!relay.has("grant")){
            JsonObject result=new Transport.Http().post(origin,"/v4/phone/invitation",Wire.object("invitationId",invitation.get("invitationId"),"secret",invitation.get("secret")));
            relay.add("gatewayCard",result.get("gatewayCard"));relay.add("grant",result.get("grant"));
        }
        JsonObject card=relay.getAsJsonObject("gatewayCard"),grant=relay.getAsJsonObject("grant"),unsigned=Wire.without(grant,"signature");
        if(!relay.has("gatewayFingerprint")||!Crypto.relayFingerprint(card).equals(Wire.string(relay,"gatewayFingerprint"))||
            !Wire.string(unsigned,"sponsor").equals(Wire.string(card,"id"))||!Wire.string(unsigned,"invitationId").equals(Wire.string(invitation,"invitationId"))||
            Wire.integer(unsigned,"expiresAt")<=System.currentTimeMillis()||
            !Crypto.verifyDual(card,Wire.array("intercom-v4/phone-invitation",origin.toString(),unsigned),grant.getAsJsonObject("signature")))throw new SecurityException("Relay invitation pin/proof rejected");
        relay.addProperty("allowLoopbackTest",allowTest);return relay;
    }
    public RelayLink(JsonObject persistedIdentity){
        config=persistedIdentity.getAsJsonObject("relay").deepCopy();home=config.getAsJsonObject("gatewayCard").deepCopy();identity=phone(persistedIdentity);
        origin=relayOrigin(Wire.string(config,"url"),config.has("allowLoopbackTest")&&config.get("allowLoopbackTest").getAsBoolean());
    }
    public void enrollProvisional(){
        JsonObject grant=config.getAsJsonObject("grant"),unsigned=Wire.without(grant,"signature");
        long time=System.currentTimeMillis();String nonce=UUID.randomUUID().toString();
        new Transport.Http().post(origin,"/v4/phone/enroll",Wire.object("card",identity.card(),"grant",grant,"time",time,"nonce",nonce,
            "signature",identity.sign(Wire.array("intercom-v4/phone-enroll",origin.toString(),identity.card(),unsigned,time,nonce))));
    }
    public void connect(){
        Session s=ensureSession();
        try{s.ready.get(30,TimeUnit.SECONDS);}
        catch(Exception error){if(sessions.get(s.id)==s)fail(error);throw new SdkException("RELAY_UNAVAILABLE",SdkException.Acceptance.REJECTED,error);}
    }
    private synchronized Session ensureSession(){
        if(closed)throw new IllegalStateException("Relay is closed");
        try{
            if(socket==null||!socket.isOpen()){
                long time=System.currentTimeMillis();String nonce=UUID.randomUUID().toString();
                JsonObject ticket=new Transport.Http().post(origin,"/v4/gateway/ticket",Wire.object("id",identity.id,"time",time,"nonce",nonce,
                    "signature",identity.sign(Wire.array("intercom-connect-v4",origin.toString(),identity.id,time,nonce))));
                URI ws=URI.create(origin.toString().replaceFirst("^https:","wss:").replaceFirst("^http:","ws:")+"/v4/socket");
                socket=new Socket(ws,Wire.string(ticket,"ticket"));
                if(!socket.connectBlocking(10,TimeUnit.SECONDS))throw new IOException("Relay connection failed");
                Socket current=socket;reader.execute(()->read(current));
            }
            if(preferred!=null&&preferred.expires>System.currentTimeMillis()+31000)return preferred;
            sessions.values().removeIf(s->{if(s.expires<=System.currentTimeMillis()){s.send.shutdownNow();return true;}return false;});
            if(sessions.size()>=2)throw new IOException("Relay session rotation limit");
            Session state=new Session();
            JsonObject hello=Wire.object("kind","hello","suite",Crypto.SUITE,"id",state.id,"from",identity.id,"to",home.get("id"),"expires",System.currentTimeMillis()+30000,
                "key",Wire.b64(state.hpke.serializePublicKey(state.keys.getPublic())));
            hello.add("signature",identity.sign(hello.deepCopy()));state.hello=hello;sessions.put(state.id,state);preferred=state;
            emit(hello);return state;
        }catch(Exception e){fail(e);throw new SdkException("RELAY_UNAVAILABLE",SdkException.Acceptance.REJECTED,e);}
    }
    private void emit(JsonObject frame){
        Socket current=socket;if(current==null||!current.isOpen())throw new SdkException("RELAY_UNAVAILABLE","Relay disconnected",SdkException.Acceptance.UNCONFIRMED);
        current.send(Wire.canonical(Wire.object("type","route","target",home.get("id"),"frame",frame)));
    }
    private void read(Socket current){
        try{
            while(!closed&&socket==current){
                String packet=current.queue.poll(35,TimeUnit.SECONDS);if(packet==null)continue;
                if(socket!=current)return;
                current.queuedBytes.addAndGet(-packet.getBytes("UTF-8").length);
                JsonObject route=Wire.parse(packet.getBytes("UTF-8")).getAsJsonObject();
                if(Wire.string(route,"type").equals("unavailable"))throw new IOException("Household unavailable");
                Wire.fields(route,"type","from","frame");
                if(!Wire.string(route,"type").equals("route")||!Wire.string(route,"from").equals(Wire.string(home,"id")))throw new SecurityException("Foreign relay peer");
                receive(route.getAsJsonObject("frame"));
            }
        }catch(Throwable e){fail(e);}
    }
    private void receive(JsonObject frame)throws Exception{
        String kind=Wire.string(frame,"kind"),id=Wire.string(frame,"id");Session s=sessions.get(id);
        if(s==null||s.expires<=System.currentTimeMillis())throw new SecurityException("Unknown/expired relay session");
        if(kind.equals("answer")){
            Wire.fields(frame,"kind","id","key","enc","signature");
            if(s.sender!=null||System.currentTimeMillis()>Wire.integer(s.hello,"expires"))throw new SecurityException("Unexpected answer");
            JsonObject answer=Wire.without(frame,"signature");
            if(!Crypto.verifyDual(home,Wire.array(Crypto.SUITE,s.hello,answer,null),frame.getAsJsonObject("signature")))throw new SecurityException("Relay handshake signature");
            s.receiver=s.hpke.setupBaseR(Wire.unb64(Wire.string(frame,"enc")),s.keys,Wire.bytes(Wire.array(Crypto.SUITE,s.hello,null,null)));
            s.sender=s.hpke.setupBaseS(s.hpke.deserializePublicKey(Wire.unb64(Wire.string(frame,"key"))),Wire.bytes(Wire.array(Crypto.SUITE,s.hello,answer,null)));
            String enc=Wire.b64(s.sender.getEncapsulation());
            emit(Wire.object("kind","finish","id",id,"enc",enc,"signature",identity.sign(Wire.array(Crypto.SUITE,s.hello,answer,enc))));
            s.ready.complete(null);return;
        }
        if(s.receiver==null||s.sender==null)throw new SecurityException("Handshake incomplete");
        String stream=Models.uuid(Wire.string(frame,"stream"));int index=(int)Wire.integer(frame,"index");
        if(index<0||index>=300)throw new SecurityException("Frame index limit");
        if(kind.equals("credit")){
            Wire.fields(frame,"kind","id","stream","index","data");
            byte[] plain=s.receiver.open(Wire.bytes(Wire.array(Crypto.SUITE,id,home.get("id"),identity.id,"credit",stream,index)),Wire.unb64(Wire.string(frame,"data")));
            CompletableFuture<Void> credit=s.credits.remove(stream+"/"+index);
            if(plain.length!=0||credit==null)throw new SecurityException("Unexpected credit");credit.complete(null);return;
        }
        Wire.fields(frame,"kind","id","stream","index","total","deadline","data");
        if(!kind.equals("chunk"))throw new SecurityException("Unexpected frame");
        int total=(int)Wire.integer(frame,"total");long deadline=Wire.integer(frame,"deadline");
        if(total<1||total>300||deadline<=System.currentTimeMillis()||deadline>System.currentTimeMillis()+30000)throw new SecurityException("Frame deadline/size");
        byte[] part=s.receiver.open(Wire.bytes(Wire.array(Crypto.SUITE,id,home.get("id"),identity.id,stream,index,total,deadline)),Wire.unb64(Wire.string(frame,"data")));
        if(deadline<=System.currentTimeMillis()||part.length>CHUNK)throw new SecurityException("Expired/oversized chunk");
        Stream incoming=s.streams.get(stream);
        if(incoming==null){if(s.streams.size()>=16)throw new SecurityException("Stream count limit");incoming=new Stream(total,deadline);s.streams.put(stream,incoming);}
        int buffered=0;for(Stream value:s.streams.values())buffered+=value.data.size();
        if(incoming.index!=index||incoming.total!=total||incoming.deadline!=deadline||incoming.data.size()+part.length>Wire.MAX_BYTES||buffered+part.length>16*1024*1024)throw new SecurityException("Stream framing");
        incoming.data.write(part);incoming.index++;
        if((index+1)%8==0||index+1==total)seal(s,new byte[0],Wire.array(Crypto.SUITE,id,identity.id,home.get("id"),"credit",stream,index),
            Wire.object("kind","credit","id",id,"stream",stream,"index",index),deadline);
        if(incoming.index!=total)return;s.streams.remove(stream);
        JsonObject rpc=Wire.parse(incoming.data.toByteArray()).getAsJsonObject();Wire.fields(rpc,"type","id","body","ok");
        if(!Wire.string(rpc,"type").equals("response"))throw new SecurityException("Unsolicited request");
        Pending p=pending.remove(Wire.string(rpc,"id"));if(p==null||p.session!=s)throw new SecurityException("Unexpected response");
        if(rpc.get("ok").getAsBoolean())p.result.complete(rpc.get("body"));
        else p.result.completeExceptionally(new SdkException("RELAY_REJECTED","Household rejected relay operation",
            rpc.getAsJsonObject("body").has("outcome")&&Wire.string(rpc.getAsJsonObject("body"),"outcome").equals("unconfirmed")?SdkException.Acceptance.UNCONFIRMED:SdkException.Acceptance.REJECTED));
    }
    private void seal(Session state,byte[] plain,JsonArray aad,JsonObject frame,long deadline)throws Exception{
        synchronized(state.sealLock){
            byte[] data=state.sender.seal(Wire.bytes(aad),plain);
            if(deadline<=System.currentTimeMillis()||closed)throw new IOException("Expired handoff");
            frame.addProperty("data",Wire.b64(data));emit(frame);
        }
    }
    public JsonElement raw(JsonObject body){
        Session session=ensureSession();String id=UUID.randomUUID().toString();long deadline=System.currentTimeMillis()+30000;
        Pending p=new Pending(session);
        if(pending.size()>=32)throw new IllegalStateException("RPC limit");pending.put(id,p);
        ScheduledFuture<?> timer=clock.schedule(()->{if(pending.get(id)==p)fail(new IOException("Relay operation deadline"));},30000,TimeUnit.MILLISECONDS);
        session.send.execute(()->{
            try{
                session.ready.get(Math.max(1,deadline-System.currentTimeMillis()),TimeUnit.MILLISECONDS);
                byte[] data=Wire.bytes(Wire.object("type","request","id",id,"body",body));
                if(data.length>Wire.MAX_BYTES)throw new IllegalArgumentException("RPC size limit");
                String stream=UUID.randomUUID().toString();int total=(data.length+CHUNK-1)/CHUNK;
                for(int start=0;start<total;start+=8){
                    int end=Math.min(start+8,total);String creditKey=stream+"/"+(end-1);CompletableFuture<Void> credit=new CompletableFuture<>();session.credits.put(creditKey,credit);
                    for(int index=start;index<end;index++){
                        seal(session,Arrays.copyOfRange(data,index*CHUNK,Math.min((index+1)*CHUNK,data.length)),
                            Wire.array(Crypto.SUITE,session.id,identity.id,home.get("id"),stream,index,total,deadline),
                            Wire.object("kind","chunk","id",session.id,"stream",stream,"index",index,"total",total,"deadline",deadline),deadline);p.sent=true;
                    }
                    credit.get(Math.max(1,deadline-System.currentTimeMillis()),TimeUnit.MILLISECONDS);
                }
            }catch(Throwable error){if(sessions.get(session.id)==session)fail(error);}
        });
        try{return p.result.get(31,TimeUnit.SECONDS);}
        catch(Exception e){Throwable cause=e instanceof ExecutionException?e.getCause():e;if(cause instanceof RuntimeException)throw(RuntimeException)cause;throw new SdkException("RELAY_UNCONFIRMED",p.sent?SdkException.Acceptance.UNCONFIRMED:SdkException.Acceptance.REJECTED,cause);}
        finally{timer.cancel(false);pending.remove(id);}
    }
    public JsonElement rpc(String operation,JsonObject body){
        String id=UUID.randomUUID().toString();JsonObject response=raw(Wire.object("protocol",4,"requestId",id,"operation",operation,"body",body)).getAsJsonObject();
        Wire.fields(response,"protocol","requestId","ok","result","error");
        if(Wire.integer(response,"protocol")!=4||!Wire.string(response,"requestId").equals(id))throw new SecurityException("Relay application response binding");
        if(!response.get("ok").getAsBoolean())throw SdkException.from(response.getAsJsonObject("error"));return response.get("result");
    }
    private synchronized void fail(Throwable reason){
        for(Pending p:pending.values())p.result.completeExceptionally(new SdkException("RELAY_UNCONFIRMED",p.sent?SdkException.Acceptance.UNCONFIRMED:SdkException.Acceptance.REJECTED,reason));pending.clear();
        for(Session s:sessions.values()){s.ready.completeExceptionally(reason);for(CompletableFuture<Void> c:s.credits.values())c.completeExceptionally(reason);s.send.shutdownNow();}
        sessions.clear();preferred=null;Socket old=socket;socket=null;if(old!=null)old.close();
    }
    @Override public void close(){closed=true;fail(new IOException("Suspended"));reader.shutdownNow();clock.shutdownNow();}
    private static final class Socket extends WebSocketClient {
        final BlockingQueue<String> queue=new ArrayBlockingQueue<>(64);
        final AtomicInteger queuedBytes=new AtomicInteger();
        Socket(URI uri,String ticket){super(uri,new Draft_6455(Collections.emptyList(),Arrays.asList(new Protocol("intercom-v4"),new Protocol("ticket."+ticket))));setConnectionLostTimeout(60);}
        @Override protected void onSetSSLParameters(SSLParameters parameters){parameters.setEndpointIdentificationAlgorithm("HTTPS");}
        @Override public void onOpen(ServerHandshake handshake){if(!"intercom-v4".equals(handshake.getFieldValue("Sec-WebSocket-Protocol")))close(1008,"Wrong protocol");}
        @Override public void onMessage(String message){int size=message.getBytes(java.nio.charset.StandardCharsets.UTF_8).length;if(size>96000||queuedBytes.addAndGet(size)>2*1024*1024||!queue.offer(message))close(1008,"Frame admission limit");}
        @Override public void onClose(int code,String reason,boolean remote){queue.offer("{\"type\":\"unavailable\"}");}
        @Override public void onError(Exception error){queue.offer("{\"type\":\"unavailable\"}");}
    }
}
