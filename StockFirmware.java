package com.toastmachine.x320testkeyimageresigner;

import java.io.IOException;
final class StockFirmware {
    static final String FINGERPRINT = "SONIM/X32003/X320:14/UKQ1.231222.001/900:user/release-keys";

    static void checkFingerprint(String fingerprint) throws IOException {
        if (!FINGERPRINT.equals(fingerprint)) {
            throw new IOException("This exporter requires the exact Sonim X320 build 900 fingerprint.");
        }
    }

    static void checkSlot(String slot) throws IOException {
        if (!"_a".equals(slot) && !"_b".equals(slot)) {
            throw new IOException("Could not identify the active boot slot.");
        }
    }
}
