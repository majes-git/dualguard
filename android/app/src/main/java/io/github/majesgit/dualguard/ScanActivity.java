package io.github.majesgit.dualguard;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.ImageFormat;
import android.graphics.drawable.GradientDrawable;
import android.hardware.camera2.CameraAccessException;
import android.hardware.camera2.CameraCaptureSession;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.hardware.camera2.CaptureRequest;
import android.hardware.camera2.params.StreamConfigurationMap;
import android.media.Image;
import android.media.ImageReader;
import android.os.Bundle;
import android.os.Handler;
import android.os.HandlerThread;
import android.util.Log;
import android.util.Size;
import android.view.Gravity;
import android.view.Surface;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.widget.FrameLayout;
import android.widget.TextView;

import java.nio.ByteBuffer;
import java.util.List;

/** Returns the text of the first QR code that the camera sees. */
public class ScanActivity extends Activity implements SurfaceHolder.Callback {
    static final String TEXT = "text";
    private static final String TAG = "DualGuard";

    private SurfaceView preview;
    private TextView hint;
    private HandlerThread thread;
    private Handler camera; // everything about the camera happens on this thread
    private CameraDevice device;
    private ImageReader reader;
    private Size size;
    private boolean swapped; // the picture of the camera lies on its side
    private boolean asked, seen, done;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        asked = state != null;
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        FrameLayout back = new FrameLayout(this);
        back.setBackgroundColor(Color.BLACK);
        preview = new SurfaceView(this);
        back.addView(preview, new FrameLayout.LayoutParams(-1, -1, Gravity.CENTER));

        View frame = new View(this);
        GradientDrawable border = new GradientDrawable();
        border.setCornerRadius(Ui.dp(this, 24));
        border.setStroke(Ui.dp(this, 3), Color.WHITE);
        frame.setBackground(border);
        int side = Ui.dp(this, 260);
        back.addView(frame, new FrameLayout.LayoutParams(side, side, Gravity.CENTER));

        FrameLayout front = new FrameLayout(this);
        hint = Ui.text(this, getString(R.string.scan_hint), 16, R.color.on_dark);
        hint.setGravity(Gravity.CENTER);
        hint.setBackground(Ui.shape(this, 0xb0000000, 16));
        hint.setPadding(Ui.dp(this, 20), Ui.dp(this, 12), Ui.dp(this, 20), Ui.dp(this, 12));
        FrameLayout.LayoutParams top = new FrameLayout.LayoutParams(-2, -2, Gravity.TOP | Gravity.CENTER_HORIZONTAL);
        top.setMargins(Ui.dp(this, 24), Ui.dp(this, 32), Ui.dp(this, 24), 0);
        front.addView(hint, top);
        FrameLayout.LayoutParams bottom = new FrameLayout.LayoutParams(-2, -2, Gravity.BOTTOM | Gravity.CENTER_HORIZONTAL);
        bottom.bottomMargin = Ui.dp(this, 32);
        front.addView(Ui.button(this, android.R.string.cancel, false, v -> finish()), bottom);
        FrameLayout page = new FrameLayout(this);
        page.addView(back);
        page.addView(front);
        Ui.edgeToEdge(this, page);
        // The picture also goes below the bars, only the texts do not.
        page.setOnApplyWindowInsetsListener((v, insets) -> {
            front.setPadding(insets.getSystemWindowInsetLeft(), insets.getSystemWindowInsetTop(),
                    insets.getSystemWindowInsetRight(), insets.getSystemWindowInsetBottom());
            return insets;
        });
        back.addOnLayoutChangeListener((v, l, t, r, b, ol, ot, or, ob) -> {
            if (r - l != or - ol || b - t != ob - ot) {
                v.post(this::fill);
            }
        });
        preview.getHolder().addCallback(this);
        preview.setVisibility(View.GONE); // until the size of the picture is known
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
            start();
        } else if (!asked) {
            asked = true;
            requestPermissions(new String[]{Manifest.permission.CAMERA}, 0);
        } else {
            hint.setText(R.string.camera_denied);
        }
    }

    private void start() {
        try {
            String id = chooseCamera();
            if (id == null) {
                fail(null);
                return;
            }
        } catch (CameraAccessException | RuntimeException e) {
            fail(e);
            return;
        }
        hint.setText(R.string.scan_hint);
        thread = new HandlerThread("camera");
        thread.start();
        camera = new Handler(thread.getLooper());
        preview.getHolder().setFixedSize(size.getWidth(), size.getHeight());
        fill();
        preview.setVisibility(View.VISIBLE); // creates the surface, which opens the camera
    }

    private String chooseCamera() throws CameraAccessException {
        CameraManager manager = getSystemService(CameraManager.class);
        String best = null;
        for (String id : manager.getCameraIdList()) {
            CameraCharacteristics c = manager.getCameraCharacteristics(id);
            Integer facing = c.get(CameraCharacteristics.LENS_FACING);
            boolean behind = facing != null && facing == CameraCharacteristics.LENS_FACING_BACK;
            StreamConfigurationMap map = c.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP);
            if (map == null || best != null && !behind) {
                continue;
            }
            best = id;
            size = chooseSize(map.getOutputSizes(ImageFormat.YUV_420_888));
            Integer turned = c.get(CameraCharacteristics.SENSOR_ORIENTATION);
            int display = getWindowManager().getDefaultDisplay().getRotation() * 90;
            swapped = ((turned == null ? 90 : turned) + display) % 180 == 90;
            if (behind) {
                break;
            }
        }
        return best;
    }

    /** About 1280 x 720 is enough for a dense code and still fast. */
    private static Size chooseSize(Size[] all) {
        Size best = all[0];
        for (Size s : all) {
            if (distance(s) < distance(best)) {
                best = s;
            }
        }
        return best;
    }

    private static long distance(Size s) {
        return Math.abs((long) s.getWidth() * s.getHeight() - 1280 * 720);
    }

    /** Makes the picture as large as the page, without changing its shape. */
    private void fill() {
        View page = (View) preview.getParent();
        if (size == null || page.getWidth() == 0) {
            return;
        }
        float w = swapped ? size.getHeight() : size.getWidth(), h = swapped ? size.getWidth() : size.getHeight();
        float scale = Math.max(page.getWidth() / w, page.getHeight() / h);
        ViewGroup.LayoutParams p = preview.getLayoutParams();
        int width = Math.round(w * scale), height = Math.round(h * scale);
        if (p.width != width || p.height != height) {
            p.width = width;
            p.height = height;
            preview.setLayoutParams(p);
        }
    }

    @Override
    public void surfaceCreated(SurfaceHolder holder) {
    }

    @Override
    public void surfaceChanged(SurfaceHolder holder, int format, int width, int height) {
        if (camera != null && size != null && width == size.getWidth() && height == size.getHeight()) {
            camera.post(() -> open(holder.getSurface()));
        }
    }

    @Override
    public void surfaceDestroyed(SurfaceHolder holder) {
        stop();
    }

    @SuppressWarnings("MissingPermission") // start has checked it
    private void open(Surface surface) {
        if (device != null || reader != null) {
            return;
        }
        reader = ImageReader.newInstance(size.getWidth(), size.getHeight(), ImageFormat.YUV_420_888, 2);
        reader.setOnImageAvailableListener(this::look, camera);
        try {
            getSystemService(CameraManager.class).openCamera(chooseCamera(), new CameraDevice.StateCallback() {
                @Override
                public void onOpened(CameraDevice d) {
                    device = d;
                    if (reader == null) { // the page was left meanwhile
                        close();
                        return;
                    }
                    capture(surface);
                }

                @Override
                public void onDisconnected(CameraDevice d) {
                    d.close();
                }

                @Override
                public void onError(CameraDevice d, int error) {
                    d.close();
                    fail(new RuntimeException("camera error " + error));
                }
            }, camera);
        } catch (CameraAccessException | RuntimeException e) {
            fail(e);
        }
    }

    private void capture(Surface surface) {
        try {
            CaptureRequest.Builder request = device.createCaptureRequest(CameraDevice.TEMPLATE_PREVIEW);
            request.addTarget(surface);
            request.addTarget(reader.getSurface());
            request.set(CaptureRequest.CONTROL_AF_MODE, CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE);
            device.createCaptureSession(List.of(surface, reader.getSurface()), new CameraCaptureSession.StateCallback() {
                @Override
                public void onConfigured(CameraCaptureSession session) {
                    try {
                        session.setRepeatingRequest(request.build(), null, camera);
                    } catch (CameraAccessException | IllegalStateException e) { // closed meanwhile
                        Log.w(TAG, "camera", e);
                    }
                }

                @Override
                public void onConfigureFailed(CameraCaptureSession session) {
                    fail(new RuntimeException("the camera does not accept the sizes"));
                }
            }, camera);
        } catch (CameraAccessException | RuntimeException e) {
            fail(e);
        }
    }

    private void look(ImageReader from) {
        String text;
        try (Image image = from.acquireLatestImage()) {
            if (image == null || done) {
                return;
            }
            Image.Plane plane = image.getPlanes()[0];
            ByteBuffer buffer = plane.getBuffer();
            int stride = plane.getRowStride();
            byte[] data = new byte[stride * image.getHeight()]; // the last row can be shorter
            buffer.get(data, 0, Math.min(buffer.remaining(), data.length));
            text = QrCode.find(data, stride, image.getWidth(), image.getHeight());
        } catch (IllegalStateException e) {
            return; // closed meanwhile
        }
        if (!seen) {
            seen = true;
            Log.i(TAG, "the camera works");
        }
        if (text != null) {
            done = true;
            runOnUiThread(() -> {
                setResult(RESULT_OK, new Intent().putExtra(TEXT, text));
                finish();
            });
        }
    }

    private void fail(Exception e) {
        Log.e(TAG, "camera", e);
        runOnUiThread(() -> hint.setText(R.string.camera_failed));
    }

    /** Runs on the thread of the camera. */
    private void close() {
        if (device != null) {
            device.close();
            device = null;
        }
        if (reader != null) {
            reader.close();
            reader = null;
        }
    }

    private void stop() {
        if (thread == null) {
            return;
        }
        camera.post(this::close);
        thread.quitSafely();
        thread = null;
        camera = null;
    }

    @Override
    protected void onPause() {
        preview.setVisibility(View.GONE); // ends in surfaceDestroyed
        stop();
        super.onPause();
    }
}
