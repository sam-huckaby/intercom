package family.intercom;

import com.google.gson.*;
import java.nio.file.*;
import java.net.URI;
import java.util.*;
import java.util.concurrent.*;
import javax.crypto.spec.SecretKeySpec;
import static family.intercom.Models.*;

/** Isolated harness only: the capability endpoint exists nowhere in production. */
public final class IntegrationProbe {
    static final class Store implements BlobStore {
        byte[] value; boolean fail;
        public byte[] load(){return value;}
        public void save(byte[] value)throws Exception{if(fail)throw new java.io.IOException("Simulated full storage");this.value=value.clone();}
    }
    static final class LosePairingAnswer implements Transport {
        final Transport http=new Transport.Http();boolean lost;
        public JsonObject post(URI origin,String path,JsonObject body){
            JsonObject response=http.post(origin,path,body);
            if(path.equals("/api/v4/pairing/confirm")&&!lost){lost=true;throw new SdkException("SIMULATED_LOST_RESPONSE","Lost pairing answer",SdkException.Acceptance.UNCONFIRMED);}
            return response;
        }
        public void cancel(){http.cancel();}
    }
    public static void main(String[] args)throws Exception {
        JsonObject config=Wire.parse(Files.readAllBytes(Paths.get(args[0]))).getAsJsonObject();
        URI origin=URI.create(Wire.string(config,"origin"));
        String path=Wire.string(config,"capability");
        Transport http=new Transport.Http();
        if(config.has("relay")&&config.get("relay").getAsBoolean()){relay(origin,path,http);return;}
        Store aid=new Store(),bid=new Store(),acache=new Store(),bcache=new Store();
        Journal aj=new Journal(acache),bj=new Journal(bcache);
        IntercomClient a=new IntercomClient(aid,aj,new LosePairingAnswer(),new Transport.Http(),RelayLink::new),b=new IntercomClient(bid,bj);
        try{a.requestPairing(origin.toString(),"Java sender",true).get();throw new AssertionError("Lost response not simulated");}catch(ExecutionException expected){}
        byte[] seed=Wire.unb64(Wire.string(Wire.parse(aid.load()).getAsJsonObject(),"seed"));
        a.close();a=new IntercomClient(aid,aj);
        try {
            for(IntercomClient c:Arrays.asList(a,b)) {
                String name=c==a?"Java sender":"Java receiver";
                String code=c.requestPairing(origin.toString(),name,true).get(20,TimeUnit.SECONDS);
                if(c==a&&!Arrays.equals(seed,Wire.unb64(Wire.string(Wire.parse(aid.load()).getAsJsonObject(),"seed"))))throw new AssertionError("Retry silently replaced identity");
                if(c.checkEnrollment().get())throw new AssertionError("Authority before approval");
                http.post(origin,path+"/approve",Wire.object("code",code,"name",name));
                if(!c.checkEnrollment().get())throw new AssertionError("Not approved");
                c.connect().get();
            }
            Directory directory=a.listDevices().get();Device target=directory.devices.stream().filter(d->d.name.equals("Java receiver")).findFirst().get();
            byte[] media=new byte[130000];new Random(4).nextBytes(media);
            PreparedMessage message=a.prepareMessage(target.destination(),"Dinner 🍽️",new Attachment("image/png",media)).get();
            DeliveryResult accepted=a.send(message).get();if(!accepted.accepted)throw new AssertionError("Not accepted");
            if(!a.retry(message.id).get().accepted)throw new AssertionError("Same-ID retry");
            bcache.fail=true;
            try{b.receivePendingMessages().get();throw new AssertionError("Ack with failed storage");}catch(ExecutionException expected){}
            bcache.fail=false;
            MessageRef ref=new MessageRef(message.id,Wire.string(Wire.parse(aid.load()).getAsJsonObject(),"deviceId"),null);
            if(!a.getStatus(ref).get().delivery.equals("pending"))throw new AssertionError("Premature delivery");
            List<ReceivedMessage> inbox=b.receivePendingMessages().get();
            if(inbox.size()!=1||!Arrays.equals(inbox.get(0).attachment(),media))throw new AssertionError("Attachment persistence");
            if(!a.getStatus(ref).get().delivery.equals("delivered"))throw new AssertionError("Missing receipt");
            b.setOpenedReceiptsEnabled(true).get();b.markOpened(ref).get();
            if(!a.getStatus(ref).get().delivery.equals("opened"))throw new AssertionError("Missing opened receipt");
            bj.evictPayload(ref);
            if(!new Journal(bcache).cachedMessages().isEmpty())throw new AssertionError("Eviction");
            if(!b.receivePendingMessages().get().isEmpty())throw new AssertionError("Dedup");
            PreparedMessage canceled=a.prepareMessage(target.destination(),"Canceled",null).get();a.send(canceled).get();
            MessageRef cancelRef=new MessageRef(canceled.id,ref.sourceId,null);
            a.cancel(cancelRef).get();
            if(!b.receivePendingMessages().get().isEmpty())throw new AssertionError("Canceled retrieval");
            if(!a.retry(canceled.id).get().delivery.equals("canceled"))throw new AssertionError("Resurrected cancel");
            a.synchronize().get();b.synchronize().get();
            b.disconnectHousehold().get();
            try{b.listDevices().get();throw new AssertionError("Revoked identity works");}catch(ExecutionException expected){}
            // Persisted keys remain after revocation; no silent replacement/recovery.
            if(bid.load()==null)throw new AssertionError("Identity discarded");
            System.out.println("Java gateway integration passed: approval, signatures, attachment, storage failure, same-ID retry, receipts, eviction, cancellation, sync, revocation.");
        }finally{a.close();b.close();}
    }
    private static void relay(URI origin,String path,Transport http)throws Exception {
        Store identity=new Store(),cache=new Store();Journal journal=new Journal(cache);
        IntercomClient client=new IntercomClient(identity,journal);
        try {
            Invitation invitation=new Invitation(Wire.bytes(http.post(origin,path+"/invitation",new JsonObject())),true,true);
            String code=client.beginEnrollment(invitation,"Java phone").get(45,TimeUnit.SECONDS);
            if(client.checkEnrollment().get())throw new AssertionError("Phone authorized before approval");
            http.post(origin,path+"/approve",Wire.object("code",code));
            if(!client.checkEnrollment().get())throw new AssertionError("Phone approval");
            client.suspendConnection();
            JsonObject seeded=http.post(origin,path+"/seed",new JsonObject());
            if(!Wire.string(http.post(origin,path+"/receipt",new JsonObject()),"delivery").equals("pending"))throw new AssertionError("Sleeping phone receipt");
            client.connect().get();
            List<ReceivedMessage> inbox=client.receivePendingMessages().get(45,TimeUnit.SECONDS);
            if(inbox.size()!=1||inbox.get(0).attachment().length!=5*1024*1024||inbox.get(0).attachment()[100]!=7)throw new AssertionError("Relay attachment");
            if(!Wire.string(http.post(origin,path+"/receipt",new JsonObject()),"delivery").equals("delivered"))throw new AssertionError("Relay receipt");
            Directory directory=client.listDevices().get();
            Device target=directory.devices.stream().filter(d->d.name.equals("Shared sender")).findFirst().get();
            PreparedMessage outgoing=client.prepareMessage(target.destination(),"From Java phone",new Attachment("image/png",new byte[400000])).get();
            if(!client.send(outgoing).get(45,TimeUnit.SECONDS).accepted)throw new AssertionError("Relay send");
            if(!client.retry(outgoing.id).get().accepted)throw new AssertionError("Relay retry");
            client.synchronize().get();
            CountDownLatch changed=new CountDownLatch(1);java.util.concurrent.atomic.AtomicReference<Throwable> failed=new java.util.concurrent.atomic.AtomicReference<>();
            AutoCloseable observation=client.observeChanges(new IntercomClient.Listener(){
                public void changed(JsonObject change){changed.countDown();}
                public void failed(Throwable e){failed.set(e);changed.countDown();}
            });
            http.post(origin,path+"/seed",new JsonObject());
            if(!changed.await(35,TimeUnit.SECONDS)||failed.get()!=null)throw new AssertionError("Relay watch",failed.get());
            observation.close();client.suspendConnection();
            System.out.println("Java local relay integration passed: remote enrollment, approval, sleeping phone, 5 MiB attachment/credits, receipts, send/retry, foreground watch.");
        }finally{client.close();}
    }
}
