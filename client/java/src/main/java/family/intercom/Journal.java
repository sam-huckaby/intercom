package family.intercom;
import com.google.gson.*;
import java.util.*;

/** One atomic snapshot combines message persistence and its delivery ledger. */
public final class Journal {
    private final BlobStore store;
    private JsonObject state;
    public Journal(BlobStore store){
        this.store=store;
        try{byte[] data=store.load();state=data==null?Wire.object("incoming",new JsonObject(),"outgoing",new JsonObject()):Wire.parse(data,64*1024*1024).getAsJsonObject();}
        catch(Exception e){throw new SdkException("STORAGE_FAILED",SdkException.Acceptance.REJECTED,e);}
    }
    private void commit(JsonObject next){
        try{store.save(Wire.bytes(next));state=next;}catch(Exception e){throw new SdkException("STORAGE_FAILED",SdkException.Acceptance.REJECTED,e);}
    }
    synchronized void prepare(Models.PreparedMessage message){
        JsonObject next=state.deepCopy(),out=next.getAsJsonObject("outgoing");
        if(out.has(message.id)&&!Wire.canonical(out.getAsJsonObject(message.id).get("message")).equals(Wire.canonical(message.content())))throw new IllegalArgumentException("Message ID conflict");
        if(!out.has(message.id)){out.add(message.id,Wire.object("message",message.content(),"state","prepared"));commit(next);}
    }
    synchronized Models.PreparedMessage outgoing(String id){return new Models.PreparedMessage(state.getAsJsonObject("outgoing").getAsJsonObject(id).getAsJsonObject("message"));}
    synchronized void status(String id,JsonObject status){
        JsonObject next=state.deepCopy(),row=next.getAsJsonObject("outgoing").getAsJsonObject(id);
        if(row!=null){
            JsonObject merged=status.deepCopy(),old=row.getAsJsonObject("status");
            if(old!=null){
                if(old.has("acceptance")&&Wire.string(old,"acceptance").equals("accepted"))merged.addProperty("acceptance","accepted");
                else if(old.has("acceptance")&&Wire.string(old,"acceptance").equals("unconfirmed")&&merged.has("acceptance")&&Wire.string(merged,"acceptance").equals("rejected"))merged.addProperty("acceptance","unconfirmed");
                if(old.has("delivery")&&Arrays.asList("delivered","opened").contains(Wire.string(old,"delivery"))&&
                    (!merged.has("delivery")||!Wire.string(merged,"delivery").equals("opened")))merged.add("delivery",old.get("delivery"));
            }
            row.add("status",merged);commit(next);
        }
    }
    /** Durable host-visible outbox/evidence; never automatically replay these rows. */
    public synchronized JsonObject outbox(){return state.getAsJsonObject("outgoing").deepCopy();}
    synchronized void cancellation(String id,JsonObject value){
        JsonObject next=state.deepCopy(),row=next.getAsJsonObject("outgoing").getAsJsonObject(id);
        if(row!=null){row.add("cancellation",value.deepCopy());commit(next);}
    }
    synchronized List<Models.PreparedMessage> outgoing(){
        List<Models.PreparedMessage> result=new ArrayList<>();
        for(JsonElement item:state.getAsJsonObject("outgoing").asMap().values())result.add(new Models.PreparedMessage(item.getAsJsonObject().getAsJsonObject("message")));
        return result;
    }
    synchronized boolean received(Models.ReceivedMessage message){
        String key=message.reference.storageKey();
        JsonObject existing=state.getAsJsonObject("incoming").getAsJsonObject(key);
        String digest=Crypto.hex(Crypto.hash(Wire.bytes(Wire.object("text",message.text,"attachment",message.metadata().get("attachment")))));
        if(existing!=null){if(!Wire.string(existing,"digest").equals(digest))throw new SecurityException("Received message ID conflict");return false;}
        JsonObject next=state.deepCopy();
        next.getAsJsonObject("incoming").add(key,Wire.object("reference",message.reference.json(),"digest",digest,"metadata",message.metadata(),
            "attachment",message.attachment()==null?null:Wire.b64(message.attachment()),"acknowledged",false));
        commit(next);return true;
    }
    synchronized List<Models.MessageRef> pendingAcknowledgments(){
        List<Models.MessageRef> refs=new ArrayList<>();
        for(JsonElement item:state.getAsJsonObject("incoming").asMap().values()){
            JsonObject row=item.getAsJsonObject();if(!row.get("acknowledged").getAsBoolean())refs.add(Models.MessageRef.parse(row.getAsJsonObject("reference")));
        }return refs;
    }
    synchronized void acknowledged(Models.MessageRef ref){
        JsonObject next=state.deepCopy();next.getAsJsonObject("incoming").getAsJsonObject(ref.storageKey()).addProperty("acknowledged",true);commit(next);
    }
    public synchronized List<Models.ReceivedMessage> cachedMessages(){
        List<Models.ReceivedMessage> result=new ArrayList<>();
        for(JsonElement item:state.getAsJsonObject("incoming").asMap().values()){
            JsonObject row=item.getAsJsonObject();if(!row.has("metadata"))continue;
            result.add(new Models.ReceivedMessage(row.getAsJsonObject("metadata"),row.get("attachment").isJsonNull()?null:Wire.unb64(Wire.string(row,"attachment"))));
        }return Collections.unmodifiableList(result);
    }
    public synchronized void evictPayload(Models.MessageRef ref){
        JsonObject next=state.deepCopy(),row=next.getAsJsonObject("incoming").getAsJsonObject(ref.storageKey());
        if(row==null)return;if(!row.get("acknowledged").getAsBoolean())throw new IllegalStateException("Cannot evict before acknowledgment");
        row.remove("metadata");row.remove("attachment");commit(next);
    }
    synchronized String cursor(){return state.has("cursor")?Wire.string(state,"cursor"):null;}
    synchronized void cursor(String cursor){JsonObject next=state.deepCopy();next.addProperty("cursor",cursor);commit(next);}
}
