package family.intercom;
import java.io.*;
import java.nio.file.*;
import java.nio.file.attribute.*;
import java.security.Key;
import java.util.*;
import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;

/** Atomic durable snapshots. Supply a separate store/path for each household. */
public interface BlobStore {
    byte[] load() throws Exception;
    void save(byte[] value) throws Exception;
    /** Test-only: not safe for acknowledging real messages across restarts. */
    final class Memory implements BlobStore {
        private byte[] data;
        public synchronized byte[] load(){return data==null?null:data.clone();}
        public synchronized void save(byte[] value){data=value.clone();}
    }
    /** Host supplies a protected AES key (Android Keystore keys are accepted). */
    final class EncryptedFile implements BlobStore {
        private final File file;private final Key key;
        public EncryptedFile(File file,Key key){this.file=file;this.key=key;}
        public synchronized byte[] load()throws Exception{
            if(!file.exists())return null;
            if(file.length()>64*1024*1024+64)throw new IOException("Snapshot size limit");
            byte[] all=Files.readAllBytes(file.toPath());
            if(all.length<29||all[0]!=4)throw new IOException("Unsupported snapshot");
            Cipher c=Cipher.getInstance("AES/GCM/NoPadding");c.init(Cipher.DECRYPT_MODE,key,new GCMParameterSpec(128,Arrays.copyOfRange(all,1,13)));
            c.updateAAD("intercom-sdk-v4".getBytes("UTF-8"));return c.doFinal(all,13,all.length-13);
        }
        public synchronized void save(byte[] value)throws Exception{
            if(value.length>64*1024*1024)throw new IOException("Snapshot size limit; evict acknowledged payloads");
            File parent=file.getAbsoluteFile().getParentFile();Files.createDirectories(parent.toPath());
            File temporary=File.createTempFile(".intercom-",".tmp",parent);
            try{
                // A sibling atomic rename preserves the previous committed snapshot on failure.
                try{Files.setPosixFilePermissions(temporary.toPath(),PosixFilePermissions.fromString("rw-------"));}catch(UnsupportedOperationException ignored){}
                Cipher c=Cipher.getInstance("AES/GCM/NoPadding");c.init(Cipher.ENCRYPT_MODE,key);
                byte[] iv=c.getIV();if(iv==null||iv.length!=12)throw new IOException("GCM provider must generate a 96-bit nonce");
                c.updateAAD("intercom-sdk-v4".getBytes("UTF-8"));
                try(FileOutputStream out=new FileOutputStream(temporary)){out.write(4);out.write(iv);out.write(c.doFinal(value));out.getFD().sync();}
                Files.move(temporary.toPath(),file.toPath(),StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING);
                try(java.nio.channels.FileChannel directory=java.nio.channels.FileChannel.open(parent.toPath(),StandardOpenOption.READ)){directory.force(true);}
            }finally{Files.deleteIfExists(temporary.toPath());}
        }
    }
}
