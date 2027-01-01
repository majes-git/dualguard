package io.github.majesgit.dualguard;

import android.graphics.Bitmap;

import com.google.zxing.BinaryBitmap;
import com.google.zxing.DecodeHintType;
import com.google.zxing.LuminanceSource;
import com.google.zxing.PlanarYUVLuminanceSource;
import com.google.zxing.RGBLuminanceSource;
import com.google.zxing.ReaderException;
import com.google.zxing.common.GlobalHistogramBinarizer;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;

import java.util.Map;

/** Finds QR codes. */
final class QrCode {
    private static final Map<DecodeHintType, ?> HARDER = Map.of(DecodeHintType.TRY_HARDER, true);

    private QrCode() {
    }

    /** Returns null if there is none. */
    static String find(Bitmap picture) {
        int w = picture.getWidth(), h = picture.getHeight();
        int[] pixels = new int[w * h];
        picture.getPixels(pixels, 0, w, 0, 0, w, h);
        for (int i = 0; i < pixels.length; i++) {
            if (pixels[i] >>> 24 < 128) {
                pixels[i] = 0xffffffff; // transparent means paper
            }
        }
        return find(new RGBLuminanceSource(w, h, pixels));
    }

    /** brightness is the first plane of a picture from the camera, with stride bytes in each row. */
    static String find(byte[] brightness, int stride, int width, int height) {
        return find(new PlanarYUVLuminanceSource(brightness, stride, height, 0, 0, width, height, false));
    }

    private static String find(LuminanceSource source) {
        try {
            return new QRCodeReader().decode(new BinaryBitmap(new HybridBinarizer(source)), HARDER).getText();
        } catch (ReaderException e) {
            // Clean pictures with tiny modules need the other method.
        }
        try {
            return new QRCodeReader().decode(new BinaryBitmap(new GlobalHistogramBinarizer(source)), HARDER).getText();
        } catch (ReaderException e) {
            return null;
        }
    }
}
