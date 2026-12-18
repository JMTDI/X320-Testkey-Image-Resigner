package com.toastmachine.x320testkeyimageresigner;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ContentValues;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.provider.MediaStore;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

public final class MainActivity extends Activity {
    private static final int PICK_MAGISK_IMAGE = 1;
    private static final ScheduledExecutorService WATCHDOG = Executors.newSingleThreadScheduledExecutor();
    private static final AtomicBoolean RUNNING = new AtomicBoolean();
    private Button install;
    private TextView status;

    @Override
    public void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        int inset = Math.round(16 * getResources().getDisplayMetrics().density);
        layout.setPadding(inset, inset, inset, inset);

        status = new TextView(this);
        status.setText("Select a Magisk-modified boot image. The app will verify it, prepare the matching vbmeta, save stock copies, then ask before writing. Root access is required.");
        status.setAccessibilityLiveRegion(TextView.ACCESSIBILITY_LIVE_REGION_POLITE);
        layout.addView(status);

        install = new Button(this);
        install.setText("Fix Header And VBmeta, And Flash");
        layout.addView(install, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        install.setOnClickListener(view -> {
            Intent pick = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            pick.setType("application/octet-stream");
            pick.addCategory(Intent.CATEGORY_OPENABLE);
            startActivityForResult(pick, PICK_MAGISK_IMAGE);
        });
        setContentView(layout);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != PICK_MAGISK_IMAGE || resultCode != RESULT_OK || data == null
                || data.getData() == null) return;
        Uri source = data.getData();
        new AlertDialog.Builder(this)
                .setTitle("Prepare and write boot and vbmeta")
                .setMessage("This prepares a signed image pair and writes two firmware partitions. A failure can prevent Android from starting. Stock copies will be saved first. Continue only if an independent recovery method is available.")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Prepare and write", (dialog, which) -> startInstall(source))
                .show();
    }

    private void startInstall(Uri source) {
        if (!RUNNING.compareAndSet(false, true)) {
            status.setText("Another operation is already running.");
            return;
        }
        install.setEnabled(false);
        status.setText("Checking the image and preparing the verified pair.");
        new Thread(() -> {
            String message;
            try {
                new File(getCacheDir(), "magisk-boot.img").delete();
                new File(getCacheDir(), "magisk-vbmeta.img").delete();
                StockFirmware.checkFingerprint(Build.FINGERPRINT);
                String slot = readSlot();
                StockFirmware.checkSlot(slot);
                preparePair(source, slot);
                runOnUiThread(() -> {
                    if (!isDestroyed()) status.setText("Pair prepared. Saving stock copies and writing partitions.");
                });
                message = writePreparedPair();
            } catch (IOException | RuntimeException e) {
                message = "Prepare/write failed. " + (e.getMessage() == null
                        ? e.getClass().getSimpleName() : e.getMessage());
            } finally {
                RUNNING.set(false);
            }
            String result = message;
            runOnUiThread(() -> {
                if (!isDestroyed()) {
                    status.setText(result);
                    install.setEnabled(true);
                }
            });
        }, "prepare-and-write").start();
    }

    private String readSlot() throws IOException {
        Process getSlot = new ProcessBuilder("/system/bin/getprop", "ro.boot.slot_suffix")
                .redirectError(new File("/dev/null")).start();
        ScheduledFuture<?> timeout = WATCHDOG.schedule(getSlot::destroyForcibly, 5, TimeUnit.SECONDS);
        try (BufferedReader input = new BufferedReader(new InputStreamReader(
                getSlot.getInputStream(), StandardCharsets.US_ASCII))) {
            String value = input.readLine();
            if (value == null || waitFor(getSlot) != 0) {
                throw new IOException("Could not read the active boot slot.");
            }
            return value;
        } finally {
            timeout.cancel(false);
            getSlot.destroy();
        }
    }

    private void preparePair(Uri source, String slot) throws IOException {
        int bootSize = partitionSize("boot" + slot);
        int vbmetaSize = partitionSize("vbmeta" + slot);
        byte[] input = readAll(getContentResolver().openInputStream(source), bootSize);
        if (input.length != bootSize) throw new IOException("Magisk image must match the active boot partition size.");
        byte[] stockBoot = readRootPartition("boot" + slot, bootSize);
        byte[] stockVbmeta = readRootPartition("vbmeta" + slot, vbmetaSize);
        byte[] key;
        try (InputStream asset = getAssets().open("testkey_rsa4096.pk8")) {
            key = readAll(asset, 4096);
        }
        AvbPair.Pair pair;
        try {
            AvbPair.validateCurrentPair(stockBoot, stockVbmeta, key);
            AvbPair.validatePatchedKernel(input, stockBoot);
            // stockBoot is boot-partition sized (tens to 100+ MB on this device) and is not
            // read again; drop the reference before create() so the garbage collector can
            // reclaim it while create() runs, instead of three such buffers being live at once.
            stockBoot = null;
            pair = AvbPair.create(input, stockVbmeta, key, bootSize);
        } catch (Exception e) {
            throw new IOException("Could not produce a correctly signed AVB pair.", e);
        }
        publishBytes(pair.boot, "magisk-boot.img");
        try {
            publishBytes(pair.vbmeta, "magisk-vbmeta.img");
        } catch (IOException e) {
            deleteDownload("magisk-boot.img");
            throw e;
        }
        try (FileOutputStream bootFile = new FileOutputStream(new File(getCacheDir(), "magisk-boot.img"));
             FileOutputStream vbmetaFile = new FileOutputStream(new File(getCacheDir(), "magisk-vbmeta.img"))) {
            bootFile.write(pair.boot);
            vbmetaFile.write(pair.vbmeta);
            bootFile.getFD().sync();
            vbmetaFile.getFD().sync();
        }
        try (FileOutputStream targetSlot = new FileOutputStream(new File(getCacheDir(), "target-slot.txt"))) {
            targetSlot.write(slot.getBytes(StandardCharsets.US_ASCII));
            targetSlot.getFD().sync();
        }
        writeBytes(new File(getCacheDir(), "target-boot-size.txt"), Integer.toString(bootSize).getBytes(StandardCharsets.US_ASCII));
        writeBytes(new File(getCacheDir(), "target-vbmeta-size.txt"), Integer.toString(vbmetaSize).getBytes(StandardCharsets.US_ASCII));
    }

    private String writePreparedPair() throws IOException {
        StockFirmware.checkFingerprint(Build.FINGERPRINT);
        String slot = readSlot();
        StockFirmware.checkSlot(slot);
        String preparedSlot;
        try (InputStream input = new java.io.FileInputStream(new File(getCacheDir(), "target-slot.txt"))) {
            preparedSlot = new String(readAll(input, 2), StandardCharsets.US_ASCII);
        }
        if (!slot.equals(preparedSlot)) throw new IOException("Active slot changed after the pair was prepared.");
        String bootName = "boot" + slot, vbmetaName = "vbmeta" + slot;
        int bootSize=partitionSize(bootName), vbmetaSize=partitionSize(vbmetaName);
        if (bootSize!=readSizeFile("target-boot-size.txt") || vbmetaSize!=readSizeFile("target-vbmeta-size.txt"))
            throw new IOException("Active partition sizes changed after preparation.");
        byte[] oldBoot = readRootPartition(bootName, bootSize);
        byte[] oldVbmeta = readRootPartition(vbmetaName, vbmetaSize);
        byte[] key;
        try (InputStream asset = getAssets().open("testkey_rsa4096.pk8")) { key = readAll(asset, 4096); }
        try { AvbPair.validateCurrentPair(oldBoot, oldVbmeta, key); }
        catch (Exception e) { throw new IOException("Active boot or vbmeta changed since preparation.", e); }
        File stockBoot = new File(getCacheDir(), bootName + "-stock.img");
        File stockVbmeta = new File(getCacheDir(), vbmetaName + "-stock.img");
        writeBytes(stockBoot, oldBoot);
        writeBytes(stockVbmeta, oldVbmeta);
        publishBytes(oldBoot, bootName + "-stock-backup.img");
        publishBytes(oldVbmeta, vbmetaName + "-stock-backup.img");
        // Both stock images are now saved to disk and published; the in-memory copies are not
        // read again (restore verification below re-reads the partitions and compares them against
        // these files on disk, streaming, instead of comparing two more full-size byte arrays).
        oldBoot = null;
        oldVbmeta = null;
        File boot = new File(getCacheDir(), "magisk-boot.img");
        File vbmeta = new File(getCacheDir(), "magisk-vbmeta.img");
        if (boot.length() != bootSize || vbmeta.length() != vbmetaSize)
            throw new IOException("Prepared image sizes are invalid.");
        IOException operationFailure = null;
        IOException restoreFailure = null;
        boolean newPairVerified = false;
        try {
            runRoot("/system/bin/blockdev --setrw /dev/block/by-name/" + vbmetaName + " && /system/bin/blockdev --setrw /dev/block/by-name/" + bootName);
            runRoot("/system/bin/dd if=" + vbmeta.getAbsolutePath() + " of=/dev/block/by-name/" + vbmetaName + " bs=4096 conv=fsync");
            runRoot("/system/bin/dd if=" + boot.getAbsolutePath() + " of=/dev/block/by-name/" + bootName + " bs=1048576 conv=fsync");
            newPairVerified = partitionMatchesFile(bootName, boot, bootSize)
                    && partitionMatchesFile(vbmetaName, vbmeta, vbmetaSize);
            if (!newPairVerified) throw new IOException("Partition readback does not match the prepared images.");
        } catch (IOException failure) {
            operationFailure = failure;
            try {
                runRoot("/system/bin/blockdev --setrw /dev/block/by-name/" + vbmetaName + " && /system/bin/blockdev --setrw /dev/block/by-name/" + bootName);
                runRoot("/system/bin/dd if=" + stockVbmeta.getAbsolutePath() + " of=/dev/block/by-name/" + vbmetaName + " bs=4096 conv=fsync");
                runRoot("/system/bin/dd if=" + stockBoot.getAbsolutePath() + " of=/dev/block/by-name/" + bootName + " bs=1048576 conv=fsync");
                if (!partitionMatchesFile(bootName, stockBoot, bootSize)
                        || !partitionMatchesFile(vbmetaName, stockVbmeta, vbmetaSize))
                    throw new IOException("Stock partition readback does not match the saved copies.");
            } catch (IOException error) {
                restoreFailure = error;
            }
        }

        IOException readOnlyFailure = null;
        try {
            runRoot("/system/bin/blockdev --setro /dev/block/by-name/" + bootName + "; a=$?; /system/bin/blockdev --setro /dev/block/by-name/" + vbmetaName + "; b=$?; test $a -eq 0 -a $b -eq 0");
        } catch (IOException error) {
            readOnlyFailure = error;
        }
        if (operationFailure != null) {
            String state = restoreFailure == null
                    ? "The saved stock pair was restored and verified."
                    : "Stock restoration could not be verified: " + restoreFailure.getMessage();
            if (readOnlyFailure != null) state += " Read-only flags could not be restored: " + readOnlyFailure.getMessage();
            throw new IOException("Partition update failed. " + state, operationFailure);
        }
        if (readOnlyFailure != null)
            return "The new pair was written and verified, but read-only flags could not be restored: " + readOnlyFailure.getMessage();
        return "The new pair was written and verified. Read-only flags were restored. Restart is required to test it.";
    }

    private byte[] oldHashRead(String name, int size) throws IOException {
        try { return MessageDigest.getInstance("SHA-256").digest(readRootPartition(name, size)); }
        catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }

    private byte[] hashFile(File file, int size) throws IOException {
        if (file.length() != size) throw new IOException("Prepared file has the wrong partition size.");
        try (InputStream input = new java.io.FileInputStream(file)) {
            try { return MessageDigest.getInstance("SHA-256").digest(readAll(input, size)); }
            catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
        }
    }

    private void writeBytes(File file, byte[] bytes) throws IOException {
        try (FileOutputStream output = new FileOutputStream(file)) { output.write(bytes); output.getFD().sync(); }
    }

    private void runRoot(String command) throws IOException {
        Process process = new ProcessBuilder("su", "-c", command)
                .redirectError(new File("/dev/null")).start();
        try {
            if (!process.waitFor(120, TimeUnit.SECONDS)) { process.destroyForcibly(); throw new IOException("Timed out running a root partition command."); }
            if (process.exitValue() != 0) throw new IOException("Root partition command failed with exit code " + process.exitValue() + ".");
        } catch (InterruptedException e) { Thread.currentThread().interrupt(); throw new IOException("Partition update interrupted.", e); }
    }

    private byte[] readRootPartition(String name, int size) throws IOException {
        Process root = new ProcessBuilder("su", "-c", "/system/bin/cat /dev/block/by-name/" + name)
                .redirectError(new File("/dev/null")).start();
        try (InputStream input = root.getInputStream()) {
            byte[] value = readAll(input, size);
            if (waitFor(root) != 0) throw new IOException("Could not read active " + name + ".");
            if (value.length != size) throw new IOException("Read " + name + " length differs from the queried partition size.");
            return value;
        } finally {
            root.destroy();
        }
    }

    // Compares a partition's contents against a file of the same expected size without holding
    // a full copy of either side in memory: readback verification previously materialized two
    // partition-sized byte arrays (one via readRootPartition, one via Files.readAllBytes) for
    // this comparison alone, on top of whatever else was already live, which is what pushed
    // this app's heap usage over the device's limit.
    private boolean partitionMatchesFile(String name, File file, int size) throws IOException {
        if (file.length() != size) return false;
        Process root = new ProcessBuilder("su", "-c", "/system/bin/cat /dev/block/by-name/" + name)
                .redirectError(new File("/dev/null")).start();
        try (InputStream partition = root.getInputStream();
             InputStream expected = new java.io.FileInputStream(file)) {
            byte[] partitionChunk = new byte[65536];
            byte[] fileChunk = new byte[65536];
            int remaining = size;
            while (remaining > 0) {
                int chunk = Math.min(partitionChunk.length, remaining);
                if (readFully(partition, partitionChunk, chunk) != chunk
                        || readFully(expected, fileChunk, chunk) != chunk) return false;
                for (int i = 0; i < chunk; i++) if (partitionChunk[i] != fileChunk[i]) return false;
                remaining -= chunk;
            }
            return waitFor(root) == 0;
        } finally {
            root.destroy();
        }
    }

    private static int readFully(InputStream input, byte[] buffer, int length) throws IOException {
        int total = 0;
        while (total < length) {
            int count = input.read(buffer, total, length - total);
            if (count == -1) break;
            total += count;
        }
        return total;
    }

    private int partitionSize(String name) throws IOException {
        String path = "/dev/block/by-name/" + name;
        Process process = new ProcessBuilder("su", "-c", "/system/bin/blockdev --getsize64 " + path)
                .redirectError(new File("/dev/null")).start();
        ScheduledFuture<?> timeout = WATCHDOG.schedule(process::destroyForcibly, 5, TimeUnit.SECONDS);
        try (BufferedReader input = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.US_ASCII))) {
            String value=input.readLine();
            if (value==null || waitFor(process)!=0) throw new IOException("Could not query " + name + " partition size.");
            long size;
            try { size=Long.parseLong(value.trim()); }
            catch (NumberFormatException e) { throw new IOException("Invalid size reported for " + name + ".",e); }
            if (size<=0 || size>Integer.MAX_VALUE) throw new IOException(name + " partition size is unsupported.");
            return (int)size;
        } finally { timeout.cancel(false); process.destroy(); }
    }

    private int readSizeFile(String name) throws IOException {
        try (InputStream input = new java.io.FileInputStream(new File(getCacheDir(), name))) {
            try { return Integer.parseInt(new String(readAll(input, 16), StandardCharsets.US_ASCII)); }
            catch (NumberFormatException e) { throw new IOException("Saved partition size is invalid.", e); }
        }
    }

    private static byte[] readAll(InputStream input, int maxSize) throws IOException {
        if (input == null) throw new IOException("Could not open the selected image.");
        ByteArrayOutputStream output = new ByteArrayOutputStream(maxSize);
        byte[] buffer = new byte[65536];
        try (InputStream source = input) {
            int count;
            while ((count = source.read(buffer)) != -1) {
                if (output.size() + count > maxSize) throw new IOException("Image exceeds the expected partition size.");
                output.write(buffer, 0, count);
            }
        }
        return output.toByteArray();
    }

    private void publishBytes(byte[] data, String filename) throws IOException {
        ContentValues values = new ContentValues();
        values.put(MediaStore.Downloads.DISPLAY_NAME, filename);
        values.put(MediaStore.Downloads.MIME_TYPE, "application/octet-stream");
        values.put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/");
        values.put(MediaStore.Downloads.IS_PENDING, 1);
        Uri collection = MediaStore.Downloads.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY);
        Uri row = getContentResolver().insert(collection, values);
        if (row == null) throw new IOException("Downloads did not accept " + filename + ".");
        boolean published = false;
        try (InputStream input = new ByteArrayInputStream(data);
             OutputStream output = getContentResolver().openOutputStream(row, "w")) {
            if (output == null) throw new IOException("Could not open " + filename + " in Downloads.");
            byte[] buffer = new byte[65536];
            int count;
            while ((count = input.read(buffer)) != -1) output.write(buffer, 0, count);
            values.clear();
            values.put(MediaStore.Downloads.IS_PENDING, 0);
            if (getContentResolver().update(row, values, null, null) != 1) {
                throw new IOException("Could not publish " + filename + ".");
            }
            published = true;
        } finally {
            if (!published) getContentResolver().delete(row, null, null);
        }
    }

    private void deleteDownload(String filename) {
        getContentResolver().delete(MediaStore.Downloads.getContentUri(MediaStore.VOLUME_EXTERNAL_PRIMARY),
                MediaStore.Downloads.DISPLAY_NAME + "=?", new String[]{filename});
    }

    private static int waitFor(Process process) throws IOException {
        if (!waitFor(process, 3)) {
            throw new IOException("The read process did not exit.");
        }
        return process.exitValue();
    }

    private static boolean waitFor(Process process, int seconds) throws IOException {
        try {
            return process.waitFor(seconds, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("The export was interrupted.", e);
        }
    }
}
