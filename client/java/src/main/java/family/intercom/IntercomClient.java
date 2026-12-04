package family.intercom;
import com.google.gson.*;
import java.net.URI;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import static family.intercom.Models.*;

/** Independent Java protocol implementation. No Android, UI or Kotlin SDK dependency. */
public final class IntercomClient implements AutoCloseable {
    public interface Listener { void changed(JsonObject change); void failed(Throwable error); }
    public interface RelayFactory { RelayLink create(JsonObject identity); }
    private final BlobStore identityStore;
    private final Journal journal;
    private final LanSession commands,watch;
    private final ExecutorService executor,watchExecutor;
    private final AtomicBoolean watching=new AtomicBoolean();
    private volatile JsonObject identity;
    private volatile RelayLink relay;
    private final RelayFactory relayFactory;
    private volatile boolean useRelay;
    private volatile boolean suspended;
    private final AtomicLong generation=new AtomicLong();
    public IntercomClient(BlobStore identityStore,Journal journal){this(identityStore,journal,new Transport.Http(),new Transport.Http(),RelayLink::new);}
    public IntercomClient(BlobStore store,Journal journal,Transport commands,Transport watch,RelayFactory relayFactory){
        this.identityStore=store;this.journal=journal;this.commands=new LanSession(commands);this.watch=new LanSession(watch);this.relayFactory=relayFactory;
        executor=pool("intercom-java-commands");watchExecutor=pool("intercom-java-watch");
        try{byte[] saved=store.load();identity=saved==null?new JsonObject():Wire.parse(saved).getAsJsonObject();}
        catch(Exception e){throw new SdkException("IDENTITY_STORAGE_FAILED",SdkException.Acceptance.REJECTED,e);}
    }
    private static ExecutorService pool(String name){return new ThreadPoolExecutor(1,1,0,TimeUnit.MILLISECONDS,new ArrayBlockingQueue<>(64),r->{Thread t=new Thread(r,name);t.setDaemon(true);return t;},new ThreadPoolExecutor.AbortPolicy());}
    private <T> CompletableFuture<T> async(Callable<T> operation){
        CompletableFuture<T> result=new CompletableFuture<>();
        long submitted=generation.get();
        try{executor.execute(()->{try{if(submitted!=generation.get())throw new CancellationException("Connection suspended");result.complete(operation.call());}catch(Throwable e){result.completeExceptionally(e);}});}
        catch(RejectedExecutionException e){result.completeExceptionally(e);}return result;
    }
    private synchronized void save(JsonObject next){
        try{identityStore.save(Wire.bytes(next));identity=next;}catch(Exception e){throw new SdkException("IDENTITY_STORAGE_FAILED",SdkException.Acceptance.REJECTED,e);}
    }
    private Crypto.SigningKey key(){return new Crypto.SigningKey(Wire.unb64(Wire.string(identity,"seed")));}
    private RelayLink relay(){
        if(!identity.has("relay"))throw new SdkException("NO_RELAY_CONFIGURED","No relay configured",SdkException.Acceptance.REJECTED);
        RelayLink current=relay;
        if(current==null){synchronized(this){if(relay==null)relay=relayFactory.create(identity.deepCopy());current=relay;}}
        return current;
    }
    /** Request local access using only an address. After the administrator enters
     * the returned code in their trusted UI, explicitly checkEnrollment/connect.
     * Retrying this method after a lost response resumes the same pending keys. */
    public CompletableFuture<String> requestPairing(String gatewayAddress,String name,boolean allowPlaintextLan){
        return async(()->{
            URI origin=AddressPairing.origin(gatewayAddress,allowPlaintextLan);
            save(AddressPairing.prepare(identity,origin,name));
            JsonObject offer=commands.transport.post(origin,"/api/v4/pairing/request",AddressPairing.packet(identity));
            save(AddressPairing.offer(identity,offer)); // Commit the provisional gateway before revealing our nonce.
            JsonObject answer=commands.transport.post(origin,"/api/v4/pairing/confirm",AddressPairing.confirmation(identity));
            save(AddressPairing.answer(identity,answer));return Wire.string(identity,"code");
        });
    }
    public CompletableFuture<String> beginEnrollment(Invitation invitation,String name){
        return async(()->{
            if(identity.has("seed"))throw new IllegalStateException("This store already owns an identity; never silently replace it");
            if(name.trim().isEmpty()||name.length()>80)throw new IllegalArgumentException("Device name length");
            Crypto.SigningKey key=new Crypto.SigningKey();
            JsonObject next=Wire.object("origin",invitation.lanOrigin.toString(),"gatewayId",invitation.gatewayId,"gatewayKey",invitation.gatewayKey,
                "scope",invitation.scope,"seed",Wire.b64(key.seed()),"invitation",invitation.value.deepCopy());
            if(invitation.scope.equals("phone")){
                Crypto.RelayIdentity phone=new Crypto.RelayIdentity(name);
                next.add("relay",RelayLink.bootstrap(invitation.value,invitation.allowLoopbackRelayTest));
                next.add("phone",Wire.object("id",phone.id,"name",phone.name,"edSeed",Wire.b64(phone.ed.seed()),"pqSeed",Wire.b64(phone.pqSeed())));
            }
            save(next);
            JsonObject caps=Wire.object("composeText",true,"captureAudio",false,"captureImage",false,"captureVideo",false,"displayText",true,"displayImages",true,"playAudio",true,"playVideo",true);
            JsonObject unsigned=Wire.object("invitationId",invitation.value.get("invitationId"),"secret",invitation.value.get("secret"),"name",name.trim(),
                "publicKey",key.publicKey(),"capabilities",caps,"clientNonce",Wire.b64(Crypto.random(32)));
            if(identity.has("phone")){
                Crypto.RelayIdentity phone=RelayLink.phone(identity);unsigned.add("relayCard",phone.card());
                unsigned.add("relayProof",phone.sign(Wire.array("intercom-v4/enrollment-relay",unsigned.deepCopy())));
            }
            JsonObject packet=unsigned.deepCopy();packet.addProperty("signature",key.sign("intercom-v4/enrollment",unsigned));
            JsonObject signed;
            try{signed=commands.transport.post(invitation.lanOrigin,"/api/v4/enroll",packet);}
            catch(SdkException error){
                if(!identity.has("phone"))throw error;
                RelayLink link=relay();link.enrollProvisional();signed=link.raw(Wire.object("op","device.enroll","body",packet)).getAsJsonObject();useRelay=true;
            }
            JsonObject answer=Crypto.verified(invitation.gatewayKey,"intercom-v4/enrollment-answer",signed);
            Wire.fields(answer,"protocol","enrollmentId","gatewayId","gatewayPublicKey","request","serverNonce","expiresAt","code");
            if(Wire.integer(answer,"protocol")!=4||!Wire.string(answer,"gatewayId").equals(invitation.gatewayId)||
                !Wire.string(answer,"gatewayPublicKey").equals(invitation.gatewayKey)||!Wire.canonical(answer.get("request")).equals(Wire.canonical(unsigned))||
                Wire.integer(answer,"expiresAt")<=System.currentTimeMillis()||Wire.unb64(Wire.string(answer,"serverNonce")).length!=32)throw new SecurityException("Enrollment transcript mismatch");
            String calculated=String.format(Locale.ROOT,"%06d",Long.parseLong(Crypto.hex(Crypto.hash(Wire.bytes(Wire.without(answer,"code")))).substring(0,12),16)%1000000);
            if(!calculated.equals(Wire.string(answer,"code")))throw new SecurityException("Comparison code mismatch");
            next=identity.deepCopy();next.add("enrollmentId",answer.get("enrollmentId"));next.add("code",answer.get("code"));next.remove("invitation");save(next);return calculated;
        });
    }
    public CompletableFuture<Boolean> checkEnrollment(){return async(this::check);}
    private boolean check(){
        if(identity.has("deviceId"))return true;
        JsonObject unsigned=Wire.object("enrollmentId",identity.get("enrollmentId"),"challenge",Wire.b64(Crypto.random(32)));
        JsonObject packet=unsigned.deepCopy();packet.addProperty("signature",key().sign("intercom-v4/enrollment-status",unsigned));
        try{
            JsonObject response=Crypto.verified(Wire.string(identity,"gatewayKey"),"intercom-v4/enrollment-status-answer",
                commands.transport.post(URI.create(Wire.string(identity,"origin")),"/api/v4/enrollment-status",packet));
            Wire.fields(response,"enrollmentId","challenge","approved","deviceId");
            if(!Wire.string(response,"enrollmentId").equals(Wire.string(unsigned,"enrollmentId"))||!Wire.string(response,"challenge").equals(Wire.string(unsigned,"challenge")))throw new SecurityException("Enrollment status binding mismatch");
            if(!response.get("approved").getAsBoolean())return false;
            JsonObject next=identity.deepCopy();next.addProperty("deviceId",uuid(Wire.string(response,"deviceId")));save(next);return true;
        }catch(SdkException error){
            if(!identity.has("phone"))throw error;
            try{
                JsonObject directory=relay().rpc("directory.list",new JsonObject()).getAsJsonObject();
                JsonObject next=identity.deepCopy();next.addProperty("deviceId",uuid(Wire.string(directory,"deviceId")));save(next);useRelay=true;return true;
            }catch(SdkException remote){if(remote.code.equals("RELAY_REJECTED"))return false;throw remote;}
        }
    }
    public CompletableFuture<Void> connect(){return async(()->{connectNow();return null;});}
    private void connectNow(){
        suspended=false;
        if(!check())throw new SdkException("AWAITING_APPROVAL","Administrator confirmation required",SdkException.Acceptance.REJECTED);
        try{commands.connect(identity,key());useRelay=false;}
        catch(SdkException error){if(!identity.has("phone"))throw error;relay().connect();useRelay=true;}
    }
    private JsonElement rpc(String operation,JsonObject body,boolean watchingLane){
        if(suspended)throw new SdkException("SUSPENDED","Explicitly connect again",SdkException.Acceptance.REJECTED);
        if(!identity.has("deviceId")||identity.has("revoked"))throw new SdkException("NOT_ENROLLED","Active enrollment required",SdkException.Acceptance.REJECTED);
        if(useRelay)return relay().rpc(operation,body);
        return (watchingLane?watch:commands).rpc(identity,key(),operation,body);
    }
    public CompletableFuture<Directory> listDevices(){return async(()->new Directory(rpc("directory.list",new JsonObject(),false).getAsJsonObject()));}
    public CompletableFuture<PreparedMessage> prepareMessage(Destination destination,String text,Attachment attachment){
        return async(()->{
            if(text.length()>16000||(text.trim().isEmpty()&&attachment==null))throw new IllegalArgumentException("Empty/oversized message");
            JsonObject body=Wire.object("id",UUID.randomUUID().toString(),"destination",destination.json(),"text",text);
            if(attachment!=null)body.add("attachment",attachment.json());PreparedMessage prepared=new PreparedMessage(body);journal.prepare(prepared);return prepared;
        });
    }
    public CompletableFuture<DeliveryResult> send(PreparedMessage message){return async(()->sendNow(message));}
    public CompletableFuture<DeliveryResult> retry(String messageId){return async(()->sendNow(journal.outgoing(uuid(messageId))));}
    private DeliveryResult sendNow(PreparedMessage message){
        journal.prepare(message);
        try{JsonObject result=rpc("message.send",message.content(),false).getAsJsonObject();journal.status(message.id,result);return new DeliveryResult(result);}
        catch(RuntimeException error){journal.status(message.id,Wire.object("id",message.id,"acceptance",
            error instanceof SdkException&&((SdkException)error).acceptance==SdkException.Acceptance.REJECTED?"rejected":"unconfirmed","delivery","pending"));throw error;}
    }
    public CompletableFuture<DeliveryResult> getStatus(MessageRef ref){return async(()->new DeliveryResult(rpc("message.status",ref.json(),false).getAsJsonObject()));}
    public CompletableFuture<JsonObject> cancel(MessageRef ref){return async(()->{
        if(!ref.sourceId.equals(Wire.string(identity,"deviceId")))throw new IllegalArgumentException("Only own outgoing messages can be canceled");
        journal.cancellation(ref.id,Wire.object("state","requested"));
        try{JsonObject result=rpc("message.cancel",ref.json(),false).getAsJsonObject();journal.cancellation(ref.id,result);return result;}
        catch(RuntimeException error){journal.cancellation(ref.id,Wire.object("state","unconfirmed"));throw error;}
    });}
    public CompletableFuture<Void> markOpened(MessageRef ref){return async(()->{JsonObject body=ref.json();body.addProperty("status","opened");rpc("message.acknowledge",body,false);return null;});}
    public CompletableFuture<Void> setOpenedReceiptsEnabled(boolean enabled){return async(()->{rpc("device.preferences",Wire.object("openedReceipts",enabled),false);return null;});}
    public CompletableFuture<List<ReceivedMessage>> receivePendingMessages(){return async(this::receive);}
    private void acknowledge(){
        for(MessageRef ref:journal.pendingAcknowledgments()){JsonObject body=ref.json();body.addProperty("status","delivered");rpc("message.acknowledge",body,false);journal.acknowledged(ref);}
    }
    private List<ReceivedMessage> receive(){
        acknowledge();List<ReceivedMessage> received=new ArrayList<>();String cursor=null;
        do{
            JsonObject body=new JsonObject();if(cursor!=null)body.addProperty("cursor",cursor);
            JsonObject page=rpc("inbox.list",body,false).getAsJsonObject();
            for(JsonElement item:page.getAsJsonArray("items")){
                JsonObject meta=item.getAsJsonObject();MessageRef ref=MessageRef.parse(meta);byte[] media=null;
                if(meta.has("attachment")&&!meta.get("attachment").isJsonNull()){
                    JsonObject attachment=meta.getAsJsonObject("attachment");long total=Wire.integer(attachment,"size");
                    if(total<1||total>8*1024*1024)throw new SecurityException("Attachment limit");
                    java.io.ByteArrayOutputStream bytes=new java.io.ByteArrayOutputStream();String digest=Wire.string(attachment,"sha256");
                    while(bytes.size()<total){
                        JsonObject request=ref.json();request.addProperty("offset",bytes.size());
                        JsonObject chunk=rpc("attachment.get",request,false).getAsJsonObject();byte[] part=Wire.unb64(Wire.string(chunk,"data"));
                        if(Wire.integer(chunk,"offset")!=bytes.size()||Wire.integer(chunk,"total")!=total||!Wire.string(chunk,"sha256").equals(digest)||
                            part.length==0||part.length>49152||bytes.size()+part.length>total)throw new SecurityException("Attachment framing");
                        bytes.write(part,0,part.length);
                    }
                    media=bytes.toByteArray();if(!Crypto.hex(Crypto.hash(media)).equals(digest))throw new SecurityException("Attachment digest mismatch");
                }
                ReceivedMessage message=new ReceivedMessage(meta,media);
                if(journal.received(message))received.add(message);
                acknowledge();
            }
            cursor=page.get("hasMore").getAsBoolean()?Wire.string(page,"cursor"):null;
        }while(cursor!=null);
        return Collections.unmodifiableList(received);
    }
    public CompletableFuture<Void> synchronize(){return async(()->{synchronizeNow();return null;});}
    private void synchronizeNow(){
        JsonObject reset=rpc("changes.list",Wire.object("reset",true),false).getAsJsonObject();String cursor=Wire.string(reset,"cursor");
        receive();
        for(PreparedMessage message:journal.outgoing()){
            JsonObject body=message.content();MessageRef ref=new MessageRef(message.id,Wire.string(identity,"deviceId"),
                body.getAsJsonObject("destination").has("peerId")?Wire.string(body.getAsJsonObject("destination"),"peerId"):null);
            try{journal.status(message.id,rpc("message.status",ref.json(),false).getAsJsonObject());}catch(SdkException e){if(e.acceptance==SdkException.Acceptance.UNCONFIRMED)throw e;}
        }
        journal.cursor(cursor);
    }
    public AutoCloseable observeChanges(Listener listener){
        if(!watching.compareAndSet(false,true))throw new IllegalStateException("Already watching");
        watchExecutor.execute(()->{
            try{
                if(journal.cursor()==null)synchronizeNow();
                while(watching.get()){
                    try{
                        JsonObject changes=rpc("changes.list",Wire.object("cursor",journal.cursor(),"waitMs",25000),true).getAsJsonObject();
                        if(!watching.get())break;
                        receive();
                        for(JsonElement change:changes.getAsJsonArray("items"))listener.changed(change.getAsJsonObject().deepCopy());
                        journal.cursor(Wire.string(changes,"cursor"));
                    }catch(SdkException error){if(error.code.equals("RESYNC_REQUIRED"))synchronizeNow();else throw error;}
                }
            }catch(Throwable error){if(watching.get())listener.failed(error);}
            finally{watching.set(false);}
        });
        return ()->{watching.set(false);watch.transport.cancel();};
    }
    public CompletableFuture<JsonObject> disconnectHousehold(){return async(()->{
        JsonObject result=rpc("device.disconnect",new JsonObject(),false).getAsJsonObject();
        JsonObject next=identity.deepCopy();next.addProperty("revoked",true);save(next);suspendConnection();return result;
    });}
    public void suspendConnection(){suspended=true;generation.incrementAndGet();watching.set(false);watch.transport.cancel();commands.transport.cancel();watch.reset();commands.reset();RelayLink link=relay;if(link!=null){link.close();relay=null;}}
    @Override public void close(){suspendConnection();executor.shutdownNow();watchExecutor.shutdownNow();}
}
