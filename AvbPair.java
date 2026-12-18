package com.toastmachine.x320testkeyimageresigner;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.Arrays;

final class AvbPair {
    static final class Pair {
        final byte[] boot, vbmeta;
        Pair(byte[] boot, byte[] vbmeta) { this.boot = boot; this.vbmeta = vbmeta; }
    }

    static Pair create(byte[] patchedBoot, byte[] stockVbmeta, byte[] privateKeyDer, int bootPartitionSize) throws Exception {
        if (patchedBoot.length != bootPartitionSize || stockVbmeta.length < 256)
            throw new IOException("Image sizes do not match the active partitions.");
        // Mutate the caller's array in place instead of cloning: this method is only ever
        // called from MainActivity.preparePair(), which does not read patchedBoot afterward,
        // and a boot partition-sized clone here nearly doubled peak heap usage.
        byte[] boot = patchedBoot;
        if (!ascii(boot, 0, "ANDROID!") || littleInt(boot, 40) != 4 || littleInt(boot, 8) != 46775540)
            throw new IOException("Magisk image does not contain the expected Android boot v4 kernel.");
        int footer = boot.length - 64;
        if (!ascii(boot, footer, "AVBf")) throw new IOException("Magisk image has no AVB footer.");
        long contentSize = longAt(boot, footer + 12), vbOffset = longAt(boot, footer + 20), vbSize = longAt(boot, footer + 28);
        if (contentSize <= 0 || contentSize > footer || vbOffset < contentSize || vbOffset > footer
                || vbSize < 256 || vbSize > footer - vbOffset)
            throw new IOException("Magisk image has invalid footer bounds.");
        // contentSize <= vbOffset always holds (checked above), so boot[0, contentLength) is never
        // mutated by the vbOffset write below; hash it in place instead of copying another
        // partition-sized array just to digest it.
        int contentLength = (int) contentSize;
        byte[] inner = Arrays.copyOfRange(boot, (int) vbOffset, (int) (vbOffset + vbSize));
        patchBootDescriptor(inner, boot, contentLength);
        System.arraycopy(inner, 0, boot, (int) vbOffset, inner.length);
        byte[] top = Arrays.copyOf(stockVbmeta, (int) (256L + longAt(stockVbmeta, 12) + longAt(stockVbmeta, 20)));
        patchBootDescriptor(top, boot, contentLength);
        sign(top, privateKeyDer);
        byte[] vbmeta = new byte[stockVbmeta.length];
        System.arraycopy(top, 0, vbmeta, 0, top.length);
        return new Pair(boot, vbmeta);
    }

    static void validateCurrentPair(byte[] boot, byte[] vbmetaPartition, byte[] privateKeyDer) throws Exception {
        checkBootHeader(boot);
        byte[] vbmeta = readVbmeta(vbmetaPartition);
        Header h = new Header(vbmeta);
        if (h.algorithm != 2 || h.hashSize != 32 || h.sigSize != 512) throw new IOException("Active vbmeta uses an unsupported algorithm.");
        int aux = 256 + h.auth;
        byte[] avbKey = Arrays.copyOfRange(vbmeta, aux + h.keyOffset, aux + h.keyOffset + h.keySize);
        int bits = intAt(avbKey, 0);
        PrivateKey privateKey = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(privateKeyDer));
        BigInteger modulus = new BigInteger(1, Arrays.copyOfRange(avbKey, 8, 8 + bits / 8));
        if (bits != 4096 || !modulus.equals(((java.security.interfaces.RSAPrivateKey) privateKey).getModulus()))
            throw new IOException("Active vbmeta does not use the expected X320 test key.");
        byte[] signed = new byte[256 + h.aux];
        System.arraycopy(vbmeta, 0, signed, 0, 256);
        System.arraycopy(vbmeta, aux, signed, 256, h.aux);
        byte[] hash = java.security.MessageDigest.getInstance("SHA-256").digest(signed);
        if (!Arrays.equals(hash, Arrays.copyOfRange(vbmeta, 256 + h.hashOffset, 256 + h.hashOffset + h.hashSize)))
            throw new IOException("Active vbmeta authentication hash is invalid.");
        java.security.PublicKey publicKey = KeyFactory.getInstance("RSA").generatePublic(
                new RSAPublicKeySpec(modulus, BigInteger.valueOf(65537)));
        Signature verifier = Signature.getInstance("SHA256withRSA");
        verifier.initVerify(publicKey); verifier.update(signed);
        if (!verifier.verify(Arrays.copyOfRange(vbmeta, 256 + h.sigOffset, 256 + h.sigOffset + h.sigSize)))
            throw new IOException("Active vbmeta RSA signature is invalid.");
        validateBootDescriptor(vbmeta, boot);
    }

    static void validatePatchedKernel(byte[] patchedBoot, byte[] stockBoot) throws IOException {
        checkBootHeader(patchedBoot);
        checkBootHeader(stockBoot);
        int stockKernelSize=littleInt(stockBoot,8), patchedKernelSize=littleInt(patchedBoot,8);
        if (stockKernelSize!=patchedKernelSize || !Arrays.equals(
                Arrays.copyOfRange(patchedBoot,4096,4096+patchedKernelSize),
                Arrays.copyOfRange(stockBoot,4096,4096+stockKernelSize)))
            throw new IOException("Magisk image kernel does not match the active slot's stock kernel.");
    }

    private static void checkBootHeader(byte[] boot) throws IOException {
        if (boot.length <= 4096 || !ascii(boot, 0, "ANDROID!") || littleInt(boot, 40) != 4
                || littleInt(boot, 8) <= 0 || (long) littleInt(boot, 8) + 4096 > boot.length)
            throw new IOException("Boot image is not the supported Android v4 layout.");
    }

    private static void validateBootDescriptor(byte[] vbmeta, byte[] boot) throws Exception {
        Header h = new Header(vbmeta);
        int start = 256 + h.auth + h.descOffset, end = start + h.descSize, found = 0;
        for (int at = start; at < end;) {
            long nextLong = at + 16L + longAt(vbmeta, at + 8);
            if (nextLong > end || nextLong <= at) throw new IOException("Invalid active vbmeta descriptor.");
            int next = (int) nextLong;
            if (longAt(vbmeta, at) == 2) {
                int nameSize=intAt(vbmeta,at+56), saltSize=intAt(vbmeta,at+60), digestSize=intAt(vbmeta,at+64);
                if (nameSize < 0 || saltSize < 0 || digestSize < 0 || at + 132L + nameSize + saltSize + digestSize > next)
                    throw new IOException("Invalid active boot hash descriptor.");
                if ("boot".equals(new String(vbmeta,at+132,nameSize,StandardCharsets.UTF_8))) {
                    long imageSize=longAt(vbmeta,at+16);
                    if (imageSize <= 0 || imageSize > boot.length || digestSize != 32 || !"sha256".equals(trimAscii(vbmeta,at+24,32)))
                        throw new IOException("Unsupported active boot descriptor.");
                    java.security.MessageDigest d=java.security.MessageDigest.getInstance("SHA-256");
                    d.update(vbmeta,at+132+nameSize,saltSize);
                    d.update(boot,0,(int)imageSize);
                    byte[] actual=d.digest();
                    if (!Arrays.equals(actual,Arrays.copyOfRange(vbmeta,at+132+nameSize+saltSize,at+132+nameSize+saltSize+digestSize)))
                        throw new IOException("Active boot does not match its vbmeta descriptor.");
                    found++;
                }
            }
            at=next;
        }
        if(found!=1)throw new IOException("Active vbmeta must have one boot hash descriptor.");
    }

    // `source`/`sourceLength` describe the boot content to hash (a prefix of the live boot
    // image buffer); callers no longer need to materialize a separate partition-sized copy.
    private static void patchBootDescriptor(byte[] image, byte[] source, int sourceLength) throws Exception {
        Header h = new Header(image);
        int start = 256 + h.auth + h.descOffset, end = start + h.descSize, found = 0;
        if (end > image.length) throw new IOException("Invalid AVB descriptor bounds.");
        for (int at = start; at < end;) {
            long nextLong = at + 16L + longAt(image, at + 8);
            if (nextLong > end || nextLong <= at) throw new IOException("Invalid AVB descriptor.");
            int next = (int) nextLong;
            if (longAt(image, at) == 2) {
                int nameSize = intAt(image, at + 56), saltSize = intAt(image, at + 60), hashSize = intAt(image, at + 64);
                if (nameSize < 0 || saltSize < 0 || hashSize < 0 || at + 132L + nameSize + saltSize + hashSize > next)
                    throw new IOException("Invalid AVB hash descriptor.");
                String name = new String(image, at + 132, nameSize, StandardCharsets.UTF_8);
                if ("boot".equals(name)) {
                    if (!"sha256".equals(trimAscii(image, at + 24, 32)) || hashSize != 32)
                        throw new IOException("Unsupported boot hash descriptor.");
                    putLong(image, at + 16, sourceLength);
                    java.security.MessageDigest d = java.security.MessageDigest.getInstance("SHA-256");
                    d.update(image, at + 132 + nameSize, saltSize);
                    d.update(source, 0, sourceLength);
                    byte[] hash = d.digest();
                    System.arraycopy(hash, 0, image, at + 132 + nameSize + saltSize, hash.length);
                    found++;
                }
            }
            at = next;
        }
        if (found != 1) throw new IOException("Expected one boot hash descriptor.");
    }

    private static void sign(byte[] image, byte[] privateKeyDer) throws Exception {
        Header h = new Header(image);
        if (h.algorithm != 2 || h.hashSize != 32 || h.sigSize != 512 || h.auth < 576)
            throw new IOException("Unsupported top-level vbmeta signing algorithm.");
        int aux = 256 + h.auth;
        byte[] avbKey = Arrays.copyOfRange(image, aux + h.keyOffset, aux + h.keyOffset + h.keySize);
        int bits = intAt(avbKey, 0);
        if (bits != 4096 || avbKey.length < 8 + bits / 8) throw new IOException("Unexpected vbmeta public key.");
        PrivateKey key = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(privateKeyDer));
        BigInteger modulus = new BigInteger(1, Arrays.copyOfRange(avbKey, 8, 8 + bits / 8));
        if (!modulus.equals(((java.security.interfaces.RSAPrivateKey) key).getModulus()))
            throw new IOException("The vbmeta key does not match the signing key.");
        byte[] signed = new byte[256 + h.aux];
        System.arraycopy(image, 0, signed, 0, 256);
        System.arraycopy(image, aux, signed, 256, h.aux);
        byte[] hash = java.security.MessageDigest.getInstance("SHA-256").digest(signed);
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(key); signature.update(signed);
        System.arraycopy(hash, 0, image, 256 + h.hashOffset, hash.length);
        System.arraycopy(signature.sign(), 0, image, 256 + h.sigOffset, h.sigSize);
    }

    private static byte[] readVbmeta(byte[] partition) throws IOException {
        if (partition.length < 256 || !ascii(partition, 0, "AVB0"))
            throw new IOException("Active vbmeta partition has an unexpected format or size.");
        long size = 256L + longAt(partition, 12) + longAt(partition, 20);
        if (size < 256 || size > partition.length) throw new IOException("Active vbmeta metadata exceeds its partition.");
        return Arrays.copyOf(partition, (int) size);
    }

    private static final class Header {
        int auth, aux, algorithm, hashOffset, hashSize, sigOffset, sigSize, keyOffset, keySize, descOffset, descSize;
        Header(byte[] b) throws IOException {
            if (b.length < 256 || !ascii(b, 0, "AVB0")) throw new IOException("Invalid AVB header.");
            long[] values = {longAt(b,12),longAt(b,20),longAt(b,32),longAt(b,40),longAt(b,48),
                    longAt(b,56),longAt(b,64),longAt(b,72),longAt(b,96),longAt(b,104)};
            for (long value : values) if (value < 0 || value > Integer.MAX_VALUE) throw new IOException("AVB offset is out of range.");
            auth=(int)values[0]; aux=(int)values[1]; algorithm=intAt(b,28); hashOffset=(int)values[2]; hashSize=(int)values[3];
            sigOffset=(int)values[4]; sigSize=(int)values[5]; keyOffset=(int)values[6]; keySize=(int)values[7];
            descOffset=(int)values[8]; descSize=(int)values[9];
            if (auth<0||aux<0||(long)256+auth+aux>b.length||(long)256+hashOffset+hashSize>256L+auth||
                (long)256+sigOffset+sigSize>256L+auth||(long)keyOffset+keySize>aux||(long)descOffset+descSize>aux)
                throw new IOException("Invalid AVB offsets.");
        }
    }
    private static boolean ascii(byte[] b,int at,String s){if(at<0||at+s.length()>b.length)return false;for(int i=0;i<s.length();i++)if(b[at+i]!=(byte)s.charAt(i))return false;return true;}
    private static String trimAscii(byte[] b,int at,int n){while(n>0&&b[at+n-1]==0)n--;return new String(b,at,n,StandardCharsets.US_ASCII);}
    private static int intAt(byte[] b,int at){return ByteBuffer.wrap(b,at,4).order(ByteOrder.BIG_ENDIAN).getInt();}
    private static int littleInt(byte[] b,int at){return ByteBuffer.wrap(b,at,4).order(ByteOrder.LITTLE_ENDIAN).getInt();}
    private static long longAt(byte[] b,int at){return ByteBuffer.wrap(b,at,8).order(ByteOrder.BIG_ENDIAN).getLong();}
    private static void putLong(byte[] b,int at,long v){ByteBuffer.wrap(b,at,8).order(ByteOrder.BIG_ENDIAN).putLong(v);}
}
