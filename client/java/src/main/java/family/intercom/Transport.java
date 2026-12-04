package family.intercom;
import com.google.gson.JsonObject;
import java.io.*;
import java.net.*;
import java.util.concurrent.atomic.AtomicReference;

/** One instance per lane; canceling a watch must not cancel a send. */
public interface Transport {
    JsonObject post(URI origin,String path,JsonObject body);
    void cancel();
    final class Http implements Transport {
        private final AtomicReference<HttpURLConnection> active=new AtomicReference<>();
        @Override public JsonObject post(URI origin,String path,JsonObject body) {
            HttpURLConnection connection=null;
            try{
                connection=(HttpURLConnection)origin.resolve(path).toURL().openConnection();active.set(connection);
                connection.setInstanceFollowRedirects(false);connection.setConnectTimeout(10000);connection.setReadTimeout(35000);
                connection.setUseCaches(false);connection.setRequestMethod("POST");connection.setDoOutput(true);
                connection.setRequestProperty("Content-Type","application/json");connection.setRequestProperty("X-Intercom-Request","4");
                byte[] payload=Wire.bytes(body);connection.setFixedLengthStreamingMode(payload.length);
                try(OutputStream out=connection.getOutputStream()){out.write(payload);}
                int status=connection.getResponseCode();
                if(status<200||status>=300)throw new IOException("Unsigned HTTP response: "+status);
                try(InputStream in=connection.getInputStream();ByteArrayOutputStream out=new ByteArrayOutputStream()){
                    byte[] buffer=new byte[8192];int n;
                    while((n=in.read(buffer))!=-1){if(out.size()+n>Wire.MAX_BYTES)throw new IOException("Response size limit");out.write(buffer,0,n);}
                    return Wire.parse(out.toByteArray()).getAsJsonObject();
                }
            }catch(Exception e){throw new SdkException("TRANSPORT_UNCONFIRMED",SdkException.Acceptance.UNCONFIRMED,e);}
            finally{if(connection!=null){active.compareAndSet(connection,null);connection.disconnect();}}
        }
        @Override public void cancel(){HttpURLConnection c=active.getAndSet(null);if(c!=null)c.disconnect();}
    }
}
